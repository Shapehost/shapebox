package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// PlanOptions are the reviewed operator choices bound into the manifest.
type PlanOptions struct {
	BootID     string
	Revocation string
	Database   string
	// VMCTLSHA256 is the staged step-03 vmctl's pin (TakesStagedVMCTL:
	// required then, refused otherwise).
	VMCTLSHA256 string
}

type installCompletion struct {
	PlanDigest string `json:"plan_sha256"`
	Files      []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	State       struct{ Path string } `json:"state"`
	MountTarget struct{ Path string } `json:"mount_target"`
}

// unhashedSecretInputs mirrors serviceinstall replay: the installer records
// the ticket without a hash on purpose.
var unhashedSecretInputs = map[string]bool{ConfigRoot + "/ticket": true}

func (e *Env) readJSON(logical string, policy ownerPolicy, maxMode uint32, out any) (Record, error) {
	r, err := e.fileRecord(logical, policy)
	if err != nil {
		return r, err
	}
	if r.Mode&^maxMode != 0 || r.Size > maxPrivateJSON {
		return r, fmt.Errorf("unprotected installation record %s", logical)
	}
	b, err := e.readSmallBounded(logical, r)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, out)
}

func (e *Env) installBinding(m *Manifest) error {
	if m5() != nil {
		return e.m5InstallBinding(m)
	}
	var net struct {
		Version    int    `json:"version"`
		DataDir    string `json:"data_dir"`
		PlanDigest string `json:"plan_sha256"`
	}
	r, err := e.readJSON(NetworkConfig, e.rootOnly(), 0o600, &net)
	if err != nil {
		return err
	}
	if net.Version != 1 || net.DataDir != DataRoot || !hexPin.MatchString(net.PlanDigest) {
		return errors.New("network configuration is not bound to this installation")
	}
	m.NetworkConfigSHA256 = r.SHA256
	var done installCompletion
	if _, err = e.readJSON(ServiceJournal+"/complete.json", e.rootOnly(), 0o600, &done); err != nil {
		return err
	}
	if done.PlanDigest != net.PlanDigest || done.State.Path != NodeState || done.MountTarget.Path != MountTarget || len(done.Files) == 0 {
		return errors.New("install journal is not bound to this installation")
	}
	m.InstallPlanSHA256 = done.PlanDigest
	current := map[string]Record{}
	for _, en := range m.Entries {
		for rel, rec := range en.Inventory {
			current[filepath.Join(en.Source, rel)] = rec
		}
	}
	seen := map[string]bool{}
	for _, f := range done.Files {
		if seen[f.Path] {
			return fmt.Errorf("installed file listed twice: %s", f.Path)
		}
		seen[f.Path] = true
		inScope := false
		for _, en := range m.Entries {
			if !en.Link && en.Origin == OriginProduct && under(f.Path, en.Source) {
				inScope = true
			}
		}
		if !inScope {
			return fmt.Errorf("installed file outside the product allowlist: %s", f.Path)
		}
		if strings.HasPrefix(f.Path, ReleaseRoot+"/") && f.Path != nodeAgentExe() {
			return fmt.Errorf("unexpected installed release file %s", f.Path)
		}
		if f.Path == nodeAgentExe() && f.SHA256 != NodeAgentSHA256 {
			return errors.New("installed release pin differs")
		}
		cur, ok := current[f.Path]
		if unhashedSecretInputs[f.Path] {
			if f.SHA256 != "" || !ok || cur.Kind != "file" {
				return fmt.Errorf("secret input differs from the installer contract: %s", f.Path)
			}
			m.InstallSecretInputs = append(m.InstallSecretInputs, f.Path)
			continue
		}
		if !hexPin.MatchString(f.SHA256) {
			return fmt.Errorf("installed file has no recorded sha256: %s", f.Path)
		}
		if !ok || cur.Kind != "file" || cur.SHA256 != f.SHA256 {
			return fmt.Errorf("installed file drifted since service-apply: %s", f.Path)
		}
	}
	for _, u := range []string{NodeUnit, HelperUnit, NetworkUnit} {
		if !seen[UnitDir+"/"+u] {
			return fmt.Errorf("install journal does not record %s", u)
		}
	}
	// The helper configuration that decided the expected helper cgroup must
	// be the installed one, byte for byte; a delegated helper also needs the
	// installed smoke profile it names.
	helperBound := false
	for _, f := range done.Files {
		if f.Path == HelperConfig && f.SHA256 == m.HelperConfigSHA256 {
			helperBound = true
		}
	}
	if !helperBound {
		return errors.New("helper configuration is not the one the install journal records")
	}
	if m.HelperDelegated != seen[HelperSmokeProfile] {
		return errors.New("helper smoke profile differs from the install journal")
	}
	sort.Strings(m.InstallSecretInputs)
	if !reflect.DeepEqual(m.InstallSecretInputs, []string{ConfigRoot + "/ticket"}) {
		return errors.New("install journal secret inputs differ")
	}
	return nil
}

// helperDelegation reads the installed helper configuration (root 0600,
// written by vmctl node service-apply) and reports whether it names the
// smoke profile, which makes the helper run in HelperSupervisorCgroup. Only
// that one key is interpreted, and nothing from the file is printed. An
// absent key means no delegation; any value other than the exact installed
// profile path is refused.
func (e *Env) helperDelegation() (bool, string, error) {
	var cfg map[string]json.RawMessage
	r, err := e.readJSON(HelperConfig, e.rootOnly(), 0o600, &cfg)
	if err != nil {
		return false, "", fmt.Errorf("helper configuration: %w", err)
	}
	if !hexPin.MatchString(r.SHA256) {
		return false, "", errors.New("helper configuration has no sha256")
	}
	raw, ok := cfg["smoke_profile_file"]
	if !ok {
		return false, r.SHA256, nil
	}
	var profile string
	if err = json.Unmarshal(raw, &profile); err != nil || profile != HelperSmokeProfile {
		return false, "", errors.New("helper configuration names an unexpected smoke profile")
	}
	return true, r.SHA256, nil
}

// checkControlPlane binds the database catalog and the typed workload state.
func (e *Env) checkControlPlane(ctx context.Context, m *Manifest) error {
	cat, err := e.Host.Catalog(ctx)
	if err != nil {
		return err
	}
	if !cat.DatabaseExists || !cat.RoleExists || cat.DatabaseOwner != DatabaseRole || !cat.RoleLogin || cat.RolePrivileged || !reflect.DeepEqual(cat.RoleDatabases, []string{DatabaseName}) || len(cat.RoleMembership) != 0 {
		b, _ := json.Marshal(cat)
		return fmt.Errorf("dedicated database or role differs: %s", b)
	}
	cp, err := e.Host.ControlPlane(ctx)
	if err != nil {
		return err
	}
	if !cp.SchemaMigrationsComplete || cp.PublicTables <= 0 {
		return errors.New("control-plane schema is not present")
	}
	// The abandon mode admits exactly its one machine and its holds (the
	// row-level snapshot binds which ones: abandonPlan, recheckAbandon).
	notDeleted, want := 0, map[string]int{}
	if m5Abandon() != nil {
		notDeleted, want = 1, abandonHolds()
	}
	if cp.MachinesNotDeleted != notDeleted {
		return fmt.Errorf("refusing: %d machine(s) are not deleted", cp.MachinesNotDeleted)
	}
	holds := map[string]int{"machine reservations": cp.MachineHolds, "checkpoint reservations": cp.CheckpointHolds, "open checkpoints": cp.CheckpointsOpen, "snapshot reservations": cp.SnapshotHolds, "publication reservations": cp.PublicationHolds, "transfer references": cp.TransferReferences}
	names := make([]string, 0, len(holds))
	for k, v := range holds {
		if v != want[k] {
			names = append(names, fmt.Sprintf("%s=%d", k, v))
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		return fmt.Errorf("refusing: holds are not zero: %s", strings.Join(names, ","))
	}
	if len(cp.Nodes) != 1 || cp.Nodes[0].ID != ReservedNodeID || cp.Nodes[0].Pool != NodePool {
		return errors.New("control plane does not hold exactly the reserved lab node")
	}
	node := cp.Nodes[0]
	switch m.Revocation {
	case RevocationRevoked:
		if node.State != "Revoked" || !node.Revoked {
			return errors.New("refusing: node is not revoked; revoke it with vmctl user node-revoke or plan with --revocation not-reached and a reviewed decision")
		}
	case RevocationNotReached:
		if node.State == "Revoked" || node.Revoked {
			return errors.New("node is revoked; plan with --revocation revoked")
		}
		if node.State != "Validating" {
			return errors.New("unexpected node state")
		}
	default:
		return errors.New("invalid revocation mode")
	}
	m.Catalog, m.ControlPlane = cat, cp
	return nil
}

func (e *Env) readDecision() (*RevocationDecision, Inventory, error) {
	inv, err := e.inventory(DecisionFile, e.rootOnly(), false)
	if err != nil {
		return nil, nil, fmt.Errorf("revocation decision record: %w", err)
	}
	r := inv["."]
	if r.Kind != "file" || r.Mode != 0o600 || r.Size > 4096 {
		return nil, nil, errors.New("revocation decision must be a root 0600 regular file")
	}
	b, err := e.readSmallBounded(DecisionFile, r)
	if err != nil {
		return nil, nil, err
	}
	var d RevocationDecision
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&d); err != nil {
		return nil, nil, fmt.Errorf("revocation decision: %w", err)
	}
	text := func(s string) bool { return strings.TrimSpace(s) != "" && len(s) <= 1024 }
	if d.Version != 1 || d.NodeID != ReservedNodeID || d.Decision != decisionValue || !text(d.Reason) || !text(d.DecidedBy) || !text(d.Reference) {
		return nil, nil, errors.New("revocation decision does not name this node and a reviewed reason")
	}
	return &d, inv, nil
}

// installRecord reads and checks the install tool's journal and its four
// receipts (read-only) and records their hashes in the manifest.
func (e *Env) installRecord(m *Manifest) (*Receipts, error) {
	jr, err := e.fileRecord(InstallJournal, e.rootOnly())
	if err != nil {
		return nil, err
	}
	raw, err := e.readSmallBounded(InstallJournal, jr)
	if err != nil {
		return nil, err
	}
	if m.Journal, err = checkJournal(raw); err != nil {
		return nil, err
	}
	if ok, err := exists(e.path(m.Journal.TicketSource)); err != nil || ok {
		return nil, fmt.Errorf("uploaded ticket source still exists: %s", m.Journal.TicketSource)
	}
	rc := &Receipts{}
	names := make([]string, 0, len(ReceiptPrefixes))
	for name := range ReceiptPrefixes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		prefix := ReceiptPrefixes[name]
		r, err := e.readJSON(InstallState+"/"+name+".json", e.rootOnly(), 0o400, rc.target(name))
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(r.SHA256, prefix) {
			return nil, fmt.Errorf("install receipt %s sha256 %s does not match the recorded %s…", name, r.SHA256, prefix)
		}
		m.ReceiptSHA256[name] = r.SHA256
	}
	if err = checkReceipts(rc, m.Journal.TicketSource); err != nil {
		return nil, err
	}
	if m5() != nil {
		dataFS, err := e.readSmall(InstallState + "/data-fs.json")
		if err != nil {
			return nil, err
		}
		node, err := e.readSmall(InstallState + "/node-prepare.json")
		if err != nil {
			return nil, err
		}
		if rc.DataFS, err = m5CheckReceipts(dataFS, node, m.ReceiptSHA256["data-fs"]); err != nil {
			return nil, err
		}
	}
	return rc, nil
}

// checkRelayInput requires the node input configuration (root 0600, bound by
// the node-prepare receipt's input hash) to carry exactly the installation's
// relay_project_percent, or no such key when the tool wrote none. Only that
// key is interpreted, and nothing from the file is printed.
func (e *Env) checkRelayInput() error {
	var cfg map[string]json.RawMessage
	if _, err := e.readJSON(InputEtc+"/node.json", e.rootOnly(), 0o600, &cfg); err != nil {
		return fmt.Errorf("node input configuration: %w", err)
	}
	raw, ok := cfg["relay_project_percent"]
	want := selected.RelayProjectPercent
	if want == 0 {
		if ok {
			return errors.New("node input configuration names a relay share the installation did not record")
		}
		return nil
	}
	if !ok || strings.TrimSpace(string(raw)) != strconv.Itoa(want) {
		return errors.New("node input configuration relay_project_percent differs from the installation")
	}
	return nil
}

// Plan verifies the exact current state and writes the private manifest. It
// performs no service, network, database, account or archive action.
//
// The post-reset shape's attach route (m5_cold.go) is the one exception: it
// attaches the lab image read-only and mounts it before it reads the lab
// filesystem, keeps that attach when it writes the manifest (bound there),
// and releases it again on every refusal after it. Its accept-loss route
// (m5_cold_loss.go, the shape w3pp-e4-cold binds) attaches nothing. Both
// may create sshd's privilege-separation directory /run/sshd, root:root 0755,
// when a reboot removed it and ssh.service is stopped, exactly as
// route-account and ssh.service's RuntimeDirectory make it, and leave it
// (m5_cold_sshd.go).
func (e *Env) Plan(ctx context.Context, o PlanOptions) (_ string, _ *Manifest, retErr error) {
	if selected == nil {
		return "", nil, errors.New("no installation selected")
	}
	if err := m5Unpinned(); err != nil {
		return "", nil, err
	}
	coldLoop = ""
	if err := coldBootAccepted(); err != nil {
		return "", nil, err
	}
	if o.BootID != runBootID() {
		return "", nil, fmt.Errorf("plan is bound to boot %s", runBootID())
	}
	if o.Database == "" {
		if m5() != nil {
			// M5-H8: r4 has no default; the decision is explicit.
			return "", nil, errors.New("database must be keep or drop (M5-H8 has no default)")
		}
		o.Database = DatabaseKeep
	}
	if o.Database != DatabaseKeep && o.Database != DatabaseDrop {
		return "", nil, errors.New("database must be keep or drop")
	}
	if o.Revocation != RevocationRevoked && o.Revocation != RevocationNotReached {
		return "", nil, errors.New("revocation must be revoked or not-reached")
	}
	if m5Abandon() != nil && (o.Revocation != RevocationRevoked || o.Database != DatabaseDrop) {
		// Runbook M-A's decisions: M5-H7 revoke, M5-H8 drop after the
		// verified dump (and only after the lab filesystem archive).
		return "", nil, errors.New("the abandon mode plans only --revocation revoked --database drop (runbook M-A decisions, kept for M-B)")
	}
	if err := CheckStagedVMCTLPin(o.VMCTLSHA256); err != nil {
		return "", nil, err
	}
	if err := e.prepareState(); err != nil {
		return "", nil, err
	}
	l, err := e.lock()
	if err != nil {
		return "", nil, err
	}
	defer l.Close()
	// Runs before the lock is released: a refused post-reset plan leaves no
	// loop device or mount of the lab image.
	attached := false
	defer func() {
		if retErr != nil && attached {
			retErr = e.coldRelease(ctx, retErr)
		}
	}()
	for _, n := range []string{manifestName, stepsDirName, dumpName, dumpPartialName, receiptName} {
		if ok, err := exists(e.path(StateDir + "/" + n)); err != nil || ok {
			return "", nil, errors.New("teardown state already exists; this is a one-run tool")
		}
	}
	if err = e.checkIdentity(ctx); err != nil {
		return "", nil, err
	}
	if m5() != nil {
		if err = e.m5RefuseCancellation(ctx); err != nil {
			return "", nil, err
		}
	}
	m := &Manifest{Version: ManifestVersion, Scope: scope, Installation: ArchiveID, Hostname: Hostname, VMUUID: VMUUID, BootID: runBootID(), Revocation: o.Revocation, Database: o.Database,
		Units: map[string]UnitState{}, Unrelated: map[string]UnitState{}, Preserved: map[string]Inventory{}, Listings: map[string]map[string]Record{}, ReceiptSHA256: map[string]string{}}

	// Install tool journal and receipts first: the control-plane account's
	// IDs come from the cp-prepare receipt, and every process and ownership
	// check below uses them.
	rc, err := e.installRecord(m)
	if err != nil {
		return "", nil, err
	}
	if m5() != nil {
		m.M5 = &M5Manifest{}
		// The staged step-03 vmctl, before anything reads the services or
		// the lab filesystem: absent or other bytes refuse here.
		if m.M5.RecoverVMCTL, err = e.planStagedVMCTL(o.VMCTLSHA256); err != nil {
			return "", nil, err
		}
	}
	cp := cpAccount(rc.CP.Account.UID, rc.CP.Account.GID)
	e.cp, m.CPAccount, m.RelayProjectPercent = &cp, cp, selected.RelayProjectPercent
	decisionPresent, err := exists(e.path(DecisionFile))
	if err != nil {
		return "", nil, err
	}
	if o.Revocation == RevocationNotReached {
		var inv Inventory
		if m.Decision, inv, err = e.readDecision(); err != nil {
			return "", nil, err
		}
		m.Preserved[DecisionFile] = inv
	} else if decisionPresent {
		return "", nil, errors.New("a revocation decision exists but the plan says revoked; remove the ambiguity before planning")
	}

	// Units and running services. The node unit may be down only in the
	// exact revoked form, and only when the plan says revoked; the typed
	// snapshot below then has to show the node Revoked (a read-only
	// observation; the teardown never revokes).
	revoked := o.Revocation == RevocationRevoked
	if m.Units[CPUnit], err = e.unitIs(ctx, CPUnit, func(u UnitState) bool {
		return loadedFrom(CPUnit)(u) && running(u) && u.UnitFileState == "enabled" && stopIsolated(u)
	}); err != nil {
		return "", nil, err
	}
	for _, n := range []string{NodeUnit, HelperUnit} {
		if m.Units[n], err = e.unitIs(ctx, n, func(u UnitState) bool {
			return loadedFrom(n)(u) && notEnabled(u) && stopIsolated(u) && installUnitAccepted(n, u, revoked)
		}); err != nil {
			return "", nil, err
		}
	}
	// A unit that has finished (failed or inactive) has had its runtime
	// data removed by systemd; its stop step requires that, so a leftover
	// refuses here rather than after the stop.
	for unit, dir := range map[string]string{NodeUnit: NodeCredentials, HelperUnit: HelperRuntimeDir} {
		if u := m.Units[unit]; u.ActiveState == "failed" || u.ActiveState == "inactive" {
			if ok, err := exists(e.path(dir)); err != nil || ok {
				return "", nil, fmt.Errorf("%s is %s but %s remains", unit, u.ActiveState, dir)
			}
		}
	}
	if m.Units[NetworkUnit], err = e.unitIs(ctx, NetworkUnit, func(u UnitState) bool {
		// After a reboot the unit never ran (coldUnitsNow binds it below).
		ran := u.ActiveState == "active" && u.SubState == "exited"
		if coldForm() != nil {
			ran = cleanlyStopped(u)
		}
		return loadedFrom(NetworkUnit)(u) && notEnabled(u) && u.ExecStop == "" && u.MainPID == 0 && ran && stopIsolated(u)
	}); err != nil {
		return "", nil, err
	}
	// The helper's expected cgroup follows from its installed configuration;
	// installBinding later binds the bytes read here to the install journal.
	if m.HelperDelegated, m.HelperConfigSHA256, err = e.helperDelegation(); err != nil {
		return "", nil, err
	}
	m.Services = serviceIdentities(cp, m.HelperDelegated)
	allowed, err := e.liveServices(ctx, m.Services, nil, nil, revoked)
	if err != nil {
		return "", nil, err
	}
	// The w3pp-e4 abandon shape's live paused VMM (m5_abandon_live.go).
	if err = e.liveVMMPlan(ctx, m, allowed); err != nil {
		return "", nil, err
	}
	if err = e.processGuard(allowed); err != nil {
		return "", nil, err
	}
	if on, err := e.Host.Listening(CPPort); err != nil || !on {
		return "", nil, errors.New("control plane is not listening on its port")
	}
	if _, residue, err := e.Host.CgroupResidue(fmt.Sprintf("/user.slice/user-%d.slice", ForwardUID)); err != nil || residue {
		return "", nil, fmt.Errorf("forwarding account session remains (%s: close any operator control-plane tunnel and see 0 established SSH sessions first)", ForwardUser)
	}
	if ok, err := exists(e.path(fmt.Sprintf("/run/user/%d", ForwardUID))); err != nil || ok {
		return "", nil, errors.New("forwarding account runtime directory remains")
	}

	// Typed control-plane state: no workloads, zero holds, revocation.
	if err = e.checkControlPlane(ctx, m); err != nil {
		return "", nil, err
	}

	// The post-reset shape: the units and the open rows first, then the
	// read-only attach, before anything reads the lab filesystem.
	if coldForm() != nil {
		units, err := e.coldPreAttach(ctx)
		if err != nil {
			return "", nil, err
		}
		var att *ColdManifest
		if coldLoss() {
			// The accept-loss route attaches nothing (m5_cold_loss.go).
			att, err = e.coldLossPlan(ctx)
		} else {
			att, err = e.coldAttach(ctx)
		}
		if err != nil {
			return "", nil, err
		}
		if att.Loss == nil {
			attached, coldLoop = true, att.LoopDevice
		}
		att.Units = units
		m.M5.Cold = att
		if att.Forwarding, err = e.coldForwarding(ctx); err != nil {
			return "", nil, err
		}
	} else if err = e.forwardingPreparedAtPlan(ctx, m); err != nil {
		// Forwarding and runtime drain. The w3pp-e4 live VMM's held network
		// is the one exemption, until 02.
		return "", nil, err
	}
	if a := m5Abandon(); a != nil {
		// Everything but the abandoned owner and its routes must be drained
		// now; the unmodified verifier runs at 03 after 02q moved them.
		h, err := e.m5Host()
		if err != nil {
			return "", nil, err
		}
		if coldLoss() {
			// The workspace is in the lab image, which is not mounted: only
			// the runtime half of the drain (m5_cold_loss.go).
			if err = h.RuntimeResidueAbsent(ctx); err != nil {
				return "", nil, fmt.Errorf("runtime residue verifier (the accept-loss route; the workspace is in the unread lab image) refused: %w", err)
			}
		} else if op := stagedClaim(); op != "" {
			// The w5ppp-i5 shape: exactly its one staged pool entry.
			if err = h.WorkspaceDrainedExceptStaged(ctx, abandonSkip(a), op); err != nil {
				return "", nil, fmt.Errorf("runtime workspace drain verifier (without the abandoned %v, with exactly the staged allocation %s) refused: %w", abandonSkip(a), op, err)
			}
		} else if err = h.WorkspaceDrainedExcept(ctx, abandonSkip(a), drainClaim()); err != nil {
			return "", nil, fmt.Errorf("runtime workspace drain verifier (without the abandoned %v) refused: %w", abandonSkip(a), err)
		}
	} else if err = e.Host.WorkspaceDrained(ctx); err != nil {
		return "", nil, fmt.Errorf("runtime workspace drain verifier refused: %w", err)
	}
	var live *LiveVMMManifest
	if m.M5 != nil {
		live = m.M5.LiveVMM
	}
	if err = e.checkNetworkAbsenceFor(ctx, live); err != nil {
		return "", nil, err
	}
	if err = e.checkMounts(); err != nil {
		return "", nil, err
	}

	if err = e.checkRelayInput(); err != nil {
		return "", nil, err
	}
	shapes := toolShapes(rc)

	// Every allowlisted path.
	for _, s := range Allowlist() {
		en := ManifestEntry{EntrySpec: s}
		ok, err := exists(e.path(s.Source))
		if err != nil {
			return "", nil, err
		}
		if !ok && !s.Optional {
			return "", nil, fmt.Errorf("required installation path missing: %s", s.Source)
		}
		if ok {
			en.Present = true
			if en.Inventory, err = e.inventory(s.Source, e.entryPolicy(s), s.Link); err != nil {
				return "", nil, err
			}
			if s.Link {
				r := en.Inventory["."]
				if r.Target != UnitDir+"/"+CPUnit || r.UID != e.RootUID || r.GID != e.RootGID {
					return "", nil, fmt.Errorf("foreign enablement link at %s", s.Source)
				}
			} else if rules, ok := shapes[s.Source]; ok {
				if err = e.checkShape(s.Source, en.Inventory, rules); err != nil {
					return "", nil, err
				}
			} else if s.Origin == OriginHelper {
				// The REV_S5 helper's guest console tail (N1): only its own
				// tree, and only for an installation whose helper keeps it.
				if s.Source != HelperConsoleRoot {
					return "", nil, fmt.Errorf("helper entry other than the console tail: %s", s.Source)
				}
				if err = e.checkConsoleTail(en.Inventory); err != nil {
					return "", nil, err
				}
			} else if s.Origin == OriginTool {
				return "", nil, fmt.Errorf("tool entry without a shape: %s", s.Source)
			} else if s.Origin == OriginLab && m5() == nil {
				return "", nil, fmt.Errorf("lab stage entry outside r4: %s", s.Source)
			}
			if err = e.checkPlacement(s); err != nil {
				return "", nil, err
			}
		}
		for _, p := range []string{s.Target, filepath.Dir(s.Target), filepath.Dir(s.Target) + anchorCreating} {
			if ok, err := exists(e.path(p)); err != nil || ok {
				return "", nil, fmt.Errorf("archive location already exists: %s", p)
			}
		}
		m.Entries = append(m.Entries, en)
	}
	if err = e.checkLinks(m); err != nil {
		return "", nil, err
	}
	for _, en := range m.Entries {
		switch en.Source {
		case NetworkJournal:
			want := map[string]bool{".": true, BootID: true, BootID + "/intent.json": true, BootID + "/complete.json": true}
			for k := range en.Inventory {
				if !want[k] {
					return "", nil, fmt.Errorf("unexpected network journal path: %s", k)
				}
			}
			if len(en.Inventory) != len(want) {
				return "", nil, errors.New("network journal is not the prepared same-boot journal")
			}
		case MountTarget:
			if en.Present && (len(en.Inventory) != 1 || en.Inventory["."].Kind != "dir" || en.Inventory["."].Mode != 0o700) {
				return "", nil, errors.New("node mount target is not an empty root 0700 directory")
			}
		}
	}
	if err = e.installBinding(m); err != nil {
		return "", nil, err
	}
	if m5() != nil {
		if err = e.m5Plan(ctx, m, rc.DataFS); err != nil {
			return "", nil, err
		}
	}
	if err = e.checkUploadedKey(); err != nil {
		return "", nil, err
	}

	// sshd: the fragment is loaded and configuration is valid. After a
	// reboot sshd -t and -T need /run/sshd, which only ssh.service's start
	// (or route-account) makes: the post-reset shape re-creates it as they
	// do (m5_cold_sshd.go).
	if m.M5 != nil && m.M5.Cold != nil {
		if m.M5.Cold.RunSSHD, err = e.ensureRunSSHD(ctx, nil); err != nil {
			return "", nil, err
		}
	}
	if err = e.Host.SSHDTest(ctx); err != nil {
		return "", nil, fmt.Errorf("sshd -t: %w", err)
	}
	ssh, err := e.Host.Unit(ctx, SSHUnit)
	if err != nil {
		return "", nil, err
	}
	m.SSHActive = ssh.ActiveState == "active"
	if _, err = e.sshdOthers(ctx); err != nil {
		return "", nil, err
	}

	// Accounts.
	for _, spec := range Accounts(cp) {
		a, err := e.Host.Account(ctx, spec)
		if err != nil {
			return "", nil, err
		}
		if !equalAccount(a, expectedAccount(spec)) {
			return "", nil, fmt.Errorf("account %s differs from the exact recorded account", spec.Name)
		}
		if ok, err := exists(e.path("/var/mail/" + spec.Name)); err != nil || ok {
			return "", nil, fmt.Errorf("mail spool for %s exists", spec.Name)
		}
		m.Accounts = append(m.Accounts, a)
	}
	if ok, err := exists(e.path(NoHome)); err != nil || ok {
		return "", nil, errors.New("/nonexistent must not exist")
	}

	// Unrelated listings and ownership that account removal would orphan.
	owned := func(r Record) bool {
		return r.UID == ForwardUID || r.UID == cp.UID || r.UID == NodeUID || r.GID == ForwardGID || r.GID == cp.GID || r.GID == NodeGID
	}
	for _, d := range preservedListings() {
		if m.Listings[d], err = e.listing(d); err != nil {
			return "", nil, err
		}
		vol := volatileNames(d)
		for n, r := range m.Listings[d] {
			if !vol[n] && owned(r) {
				m.OrphanedOwnership = append(m.OrphanedOwnership, d+"/"+n)
			}
		}
	}
	sort.Strings(m.OrphanedOwnership)
	if m.RunningServices, err = e.Host.RunningServices(ctx); err != nil {
		return "", nil, err
	}
	for _, n := range []string{ObjectStoreUnit, PostgresUnit} {
		if m.Unrelated[n], err = e.Host.Unit(ctx, n); err != nil {
			return "", nil, err
		}
	}
	if u := m.Unrelated[PostgresUnit]; u.ActiveState != "active" || u.MainPID <= 1 {
		return "", nil, errors.New("PostgreSQL is not running")
	}
	if m.Firewall, err = e.Host.Firewall(ctx); err != nil {
		return "", nil, err
	}
	if err = e.checkPreserved(m); err != nil {
		return "", nil, err
	}
	if err = e.writeNew(StateDir+"/"+manifestName, m); err != nil {
		return "", nil, err
	}
	r, err := e.fileRecord(StateDir+"/"+manifestName, e.rootOnly())
	return r.SHA256, m, err
}
