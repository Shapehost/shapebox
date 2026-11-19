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
	"strings"
)

// PlanOptions are the reviewed operator choices bound into the manifest.
type PlanOptions struct {
	BootID     string
	Revocation string
	Database   string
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
	if cp.MachinesNotDeleted != 0 {
		return fmt.Errorf("refusing: %d machine(s) are not deleted", cp.MachinesNotDeleted)
	}
	holds := map[string]int{"machine reservations": cp.MachineHolds, "checkpoint reservations": cp.CheckpointHolds, "open checkpoints": cp.CheckpointsOpen, "snapshot reservations": cp.SnapshotHolds, "publication reservations": cp.PublicationHolds, "transfer references": cp.TransferReferences}
	names := make([]string, 0, len(holds))
	for k, v := range holds {
		if v != 0 {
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

// Plan verifies the exact current state and writes the private manifest. It
// performs no service, network, database, account or archive action.
func (e *Env) Plan(ctx context.Context, o PlanOptions) (string, *Manifest, error) {
	if o.BootID != BootID {
		return "", nil, fmt.Errorf("plan is bound to boot %s", BootID)
	}
	if o.Database == "" {
		o.Database = DatabaseKeep
	}
	if o.Database != DatabaseKeep && o.Database != DatabaseDrop {
		return "", nil, errors.New("database must be keep or drop")
	}
	if o.Revocation != RevocationRevoked && o.Revocation != RevocationNotReached {
		return "", nil, errors.New("revocation must be revoked or not-reached")
	}
	if err := e.prepareState(); err != nil {
		return "", nil, err
	}
	l, err := e.lock()
	if err != nil {
		return "", nil, err
	}
	defer l.Close()
	for _, n := range []string{manifestName, stepsDirName, dumpName, dumpPartialName, receiptName} {
		if ok, err := exists(e.path(StateDir + "/" + n)); err != nil || ok {
			return "", nil, errors.New("teardown state already exists; this is a one-run tool")
		}
	}
	if err = e.checkIdentity(ctx); err != nil {
		return "", nil, err
	}
	m := &Manifest{Version: ManifestVersion, Scope: scope, Hostname: Hostname, VMUUID: VMUUID, BootID: BootID, Revocation: o.Revocation, Database: o.Database,
		Units: map[string]UnitState{}, Unrelated: map[string]UnitState{}, Preserved: map[string]Inventory{}, Listings: map[string]map[string]Record{}, ReceiptSHA256: map[string]string{}}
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

	// Units and running services.
	if m.Units[CPUnit], err = e.unitIs(ctx, CPUnit, func(u UnitState) bool {
		return loadedFrom(CPUnit)(u) && u.ActiveState == "active" && u.SubState == "running" && u.UnitFileState == "enabled" && stopIsolated(u)
	}); err != nil {
		return "", nil, err
	}
	for _, n := range []string{NodeUnit, HelperUnit} {
		if m.Units[n], err = e.unitIs(ctx, n, func(u UnitState) bool {
			return loadedFrom(n)(u) && notEnabled(u) && stopIsolated(u) && ((u.ActiveState == "active" && u.SubState == "running") || stopped(u) || restarting(u))
		}); err != nil {
			return "", nil, err
		}
	}
	if m.Units[NetworkUnit], err = e.unitIs(ctx, NetworkUnit, func(u UnitState) bool {
		return loadedFrom(NetworkUnit)(u) && notEnabled(u) && u.ExecStop == "" && u.MainPID == 0 && u.ActiveState == "active" && u.SubState == "exited" && stopIsolated(u)
	}); err != nil {
		return "", nil, err
	}
	// The helper's expected cgroup follows from its installed configuration;
	// installBinding later binds the bytes read here to the install journal.
	if m.HelperDelegated, m.HelperConfigSHA256, err = e.helperDelegation(); err != nil {
		return "", nil, err
	}
	m.Services = serviceIdentities(m.HelperDelegated)
	allowed, err := e.liveServices(ctx, m.Services, nil)
	if err != nil {
		return "", nil, err
	}
	if err = e.processGuard(allowed); err != nil {
		return "", nil, err
	}
	if on, err := e.Host.Listening(CPPort); err != nil || !on {
		return "", nil, errors.New("control plane is not listening on its port")
	}
	if _, residue, err := e.Host.CgroupResidue(fmt.Sprintf("/user.slice/user-%d.slice", ForwardUID)); err != nil || residue {
		return "", nil, errors.New("forwarding account session remains")
	}
	if ok, err := exists(e.path(fmt.Sprintf("/run/user/%d", ForwardUID))); err != nil || ok {
		return "", nil, errors.New("forwarding account runtime directory remains")
	}

	// Typed control-plane state: no workloads, zero holds, revocation.
	if err = e.checkControlPlane(ctx, m); err != nil {
		return "", nil, err
	}

	// Forwarding and runtime drain.
	if err = e.Host.ForwardingPrepared(ctx); err != nil {
		return "", nil, fmt.Errorf("same-boot forwarding preparation not verified: %w", err)
	}
	if err = e.Host.WorkspaceDrained(ctx); err != nil {
		return "", nil, fmt.Errorf("runtime workspace drain verifier refused: %w", err)
	}
	if err = e.checkNetworkAbsence(ctx); err != nil {
		return "", nil, err
	}
	if err = e.checkMounts(); err != nil {
		return "", nil, err
	}

	// Install tool journal and receipts.
	jr, err := e.fileRecord(InstallJournal, e.rootOnly())
	if err != nil {
		return "", nil, err
	}
	raw, err := e.readSmallBounded(InstallJournal, jr)
	if err != nil {
		return "", nil, err
	}
	if m.Journal, err = checkJournal(raw); err != nil {
		return "", nil, err
	}
	if ok, err := exists(e.path(m.Journal.TicketSource)); err != nil || ok {
		return "", nil, fmt.Errorf("uploaded ticket source still exists: %s", m.Journal.TicketSource)
	}
	var rc Receipts
	for name, prefix := range ReceiptPrefixes {
		r, err := e.readJSON(InstallState+"/"+name+".json", e.rootOnly(), 0o400, rc.target(name))
		if err != nil {
			return "", nil, err
		}
		if !strings.HasPrefix(r.SHA256, prefix) {
			return "", nil, fmt.Errorf("install receipt %s sha256 %s does not match the recorded %s…", name, r.SHA256, prefix)
		}
		m.ReceiptSHA256[name] = r.SHA256
	}
	if err = checkReceipts(&rc, m.Journal.TicketSource); err != nil {
		return "", nil, err
	}
	shapes := toolShapes(&rc)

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
			} else if s.Origin == OriginTool {
				return "", nil, fmt.Errorf("tool entry without a shape: %s", s.Source)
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
	if err = e.checkUploadedKey(); err != nil {
		return "", nil, err
	}

	// sshd: the fragment is loaded and configuration is valid.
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
	for _, spec := range Accounts() {
		a, err := e.Host.Account(ctx, spec.Name)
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
		return r.UID == ForwardUID || r.UID == CPUID || r.UID == NodeUID || r.GID == ForwardGID || r.GID == CPGID || r.GID == NodeGID
	}
	for _, d := range preservedListings {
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
