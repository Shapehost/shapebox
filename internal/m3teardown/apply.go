package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/idleexit"
)

// sshdCheckAddresses are the peers the install tool compared.
var sshdCheckAddresses = []string{"127.0.0.1", "192.168.122.1"}

// sshdOthers returns the canonical hash and count of the effective sshd
// settings of every account except the forwarding account.
func (e *Env) sshdOthers(ctx context.Context) (map[string]any, error) {
	names, err := e.Host.PasswdNames(ctx)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	all := map[string][]string{}
	root := false
	for _, n := range names {
		if n == ForwardUser {
			continue
		}
		root = root || n == "root"
		for _, a := range sshdCheckAddresses {
			lines, err := e.Host.SSHDEffective(ctx, n, a)
			if err != nil {
				return nil, err
			}
			all[n+"@"+a] = lines
		}
	}
	if !root {
		return nil, errors.New("root account missing from the sshd comparison")
	}
	return map[string]any{"sha256": digest(canonical(all)), "checks": len(all)}, nil
}

// ---------- manifest and journal ----------

func (e *Env) loadManifest(sha string) (*Manifest, error) {
	if !hexPin.MatchString(sha) {
		return nil, errors.New("exact manifest sha256 required")
	}
	if err := coldBootAccepted(); err != nil {
		return nil, err
	}
	r, err := e.fileRecord(StateDir+"/"+manifestName, e.rootOnly())
	if err != nil {
		return nil, err
	}
	if r.SHA256 != sha || r.Mode != 0o600 || r.UID != e.RootUID {
		return nil, errors.New("teardown manifest differs from the reviewed sha256")
	}
	var m Manifest
	if err = e.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
		return nil, err
	}
	if m.Version != ManifestVersion || m.Scope != scope || m.Installation != ArchiveID || m.Hostname != Hostname || m.VMUUID != VMUUID || m.BootID != runBootID() {
		return nil, errors.New("manifest is not bound to this teardown")
	}
	if m.CPAccount.Name != CPUser || !validCPAccount(m.CPAccount) || m.RelayProjectPercent != selected.RelayProjectPercent {
		return nil, errors.New("manifest control-plane account or relay share differs")
	}
	if !reflect.DeepEqual(m.Services, serviceIdentities(m.CPAccount, m.HelperDelegated)) || !hexPin.MatchString(m.HelperConfigSHA256) {
		return nil, errors.New("manifest service identities differ")
	}
	if m.Database != DatabaseKeep && m.Database != DatabaseDrop {
		return nil, errors.New("manifest database choice differs")
	}
	switch m.Revocation {
	case RevocationRevoked:
		if m.Decision != nil || len(m.Preserved) != 0 {
			return nil, errors.New("manifest revocation binding differs")
		}
	case RevocationNotReached:
		if m.Decision == nil || len(m.Preserved) != 1 || m.Preserved[DecisionFile] == nil {
			return nil, errors.New("manifest revocation binding differs")
		}
	default:
		return nil, errors.New("manifest revocation binding differs")
	}
	if len(m.Accounts) != len(Accounts(m.CPAccount)) {
		return nil, errors.New("manifest accounts differ")
	}
	for i, spec := range Accounts(m.CPAccount) {
		if !equalAccount(m.Accounts[i], expectedAccount(spec)) {
			return nil, errors.New("manifest accounts differ")
		}
	}
	spec := Allowlist()
	if len(m.Entries) != len(spec) {
		return nil, errors.New("manifest allowlist differs")
	}
	for i, en := range m.Entries {
		if en.EntrySpec != spec[i] || (!en.Present && !en.Optional) || en.Present != (en.Inventory != nil) {
			return nil, errors.New("manifest allowlist differs")
		}
	}
	if len(m.Listings) != len(preservedListings()) {
		return nil, errors.New("manifest listing set differs")
	}
	for _, d := range preservedListings() {
		if _, ok := m.Listings[d]; !ok {
			return nil, errors.New("manifest listing set differs")
		}
	}
	if len(m.Unrelated) != 2 || m.Unrelated[PostgresUnit].MainPID <= 1 {
		return nil, errors.New("manifest unrelated units differ")
	}
	if !helperBindingConsistent(&m) {
		return nil, errors.New("manifest helper configuration binding differs")
	}
	if !installRecordConsistent(&m) {
		return nil, errors.New("manifest install journal or receipt binding differs")
	}
	if (m.M5 != nil) != (m5() != nil) {
		return nil, errors.New("manifest revision differs from the installation")
	}
	if m.M5 != nil && !m5ManifestConsistent(&m) {
		return nil, errors.New("manifest M5 binding differs")
	}
	return &m, nil
}

// installRecordConsistent re-checks, at apply, what plan derived from the
// install journal and receipts: the journal hash plan printed for review (the
// only record of it for an installation that never recorded one) and the
// receipt hashes are exactly the ones the manifest's own inventory of the
// install state holds, the receipts carry the installation's pins, and the
// journal binding has the expected length and ticket source. The inventory
// itself is re-taken against the manifest before every mutating step
// (verifyEntries), so the receipt's install_journal_sha256 is the file's.
func installRecordConsistent(m *Manifest) bool {
	var inv Inventory
	n := 0
	for _, en := range m.Entries {
		if en.Source == InstallState {
			inv, n = en.Inventory, n+1
		}
	}
	if n != 1 || inv == nil {
		return false
	}
	j, ok := inv["journal.jsonl"]
	if !ok || j.Kind != "file" || !hexPin.MatchString(m.Journal.SHA256) || j.SHA256 != m.Journal.SHA256 || !strings.HasPrefix(m.Journal.SHA256, JournalPrefix) || m.Journal.Lines != len(ExpectedJournal()) {
		return false
	}
	if selected.TicketSource != "" && m.Journal.TicketSource != selected.TicketSource {
		return false
	}
	if len(m.ReceiptSHA256) != len(ReceiptPrefixes) {
		return false
	}
	for name, prefix := range ReceiptPrefixes {
		got := m.ReceiptSHA256[name]
		r, ok := inv[name+".json"]
		if !ok || r.Kind != "file" || !hexPin.MatchString(got) || !strings.HasPrefix(got, prefix) || r.SHA256 != got {
			return false
		}
	}
	return true
}

// helperBindingConsistent re-checks, at apply, what plan derived from one read
// of the installed configuration: the recorded helper.json hash is the one the
// manifest's own inventory holds, and the helper is delegated exactly when that
// inventory holds the smoke profile. The entries themselves are re-inventoried
// against the manifest before every mutating step (verifyEntries).
func helperBindingConsistent(m *Manifest) bool {
	var cfg, profile []Record
	for _, en := range m.Entries {
		for rel, rec := range en.Inventory {
			switch filepath.Join(en.Source, rel) {
			case HelperConfig:
				cfg = append(cfg, rec)
			case HelperSmokeProfile:
				profile = append(profile, rec)
			}
		}
	}
	return len(cfg) == 1 && cfg[0].Kind == "file" && hexPin.MatchString(m.HelperConfigSHA256) && cfg[0].SHA256 == m.HelperConfigSHA256 &&
		len(profile) <= 1 && (len(profile) == 1 && profile[0].Kind == "file") == m.HelperDelegated
}

type stepRecord struct {
	ManifestSHA256 string          `json:"manifest_sha256"`
	Step           string          `json:"step"`
	Detail         json.RawMessage `json:"detail,omitempty"`
}

func (e *Env) stepFile(step, kind string) string {
	return StateDir + "/" + stepsDirName + "/" + step + "." + kind + ".json"
}

func (e *Env) readStep(step, kind, sha string) (bool, json.RawMessage, error) {
	p := e.stepFile(step, kind)
	if ok, err := exists(e.path(p)); err != nil || !ok {
		return false, nil, err
	}
	var r stepRecord
	if err := e.readPrivate(p, &r); err != nil {
		return false, nil, err
	}
	if r.ManifestSHA256 != sha || r.Step != step {
		return false, nil, fmt.Errorf("journal record %s is bound to another manifest", p)
	}
	return true, r.Detail, nil
}

func (e *Env) writeStep(step, kind, sha string, detail any, match bool) error {
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	rec := stepRecord{sha, step, raw}
	if match {
		return e.writeOrMatch(e.stepFile(step, kind), rec)
	}
	return e.writeNew(e.stepFile(step, kind), rec)
}

const (
	stepRecheck       = "00-workload-recheck"
	stepNodeStop      = "01-node-stop"
	stepHelperStop    = "02-helper-stop"
	stepForwarding    = "03-forwarding-rollback"
	stepNetworkStop   = "04-network-unit-stop"
	stepCPStop        = "05-cp-stop"
	stepSettled       = "06-paths-settled"
	stepDump          = "07-database-dump"
	stepDatabase      = "08-database"
	stepAnchors       = "09-anchors"
	stepUnitsUnloaded = "11-units-unloaded"
)

func archiveStep(i int) string    { return fmt.Sprintf("10-archive-%02d", i) }
func accountStep(n string) string { return "12-account-" + n }
func sshdStep() string            { return archiveStep(0) + "-sshd" }
func stopStepFor(unit string) string {
	switch unit {
	case NodeUnit:
		return stepNodeStop
	case HelperUnit:
		return stepHelperStop
	case NetworkUnit:
		return stepNetworkStop
	}
	return stepCPStop
}

// stoppingUnits is the set of installation units whose stop this run has
// begun (an intent record) without completing it: after an interruption such
// a unit may already be stopped, which its step then verifies.
func (e *Env) stoppingUnits(sha string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, u := range installUnits {
		ok, _, err := e.readStep(stopStepFor(u), "intent", sha)
		if err != nil {
			return nil, err
		}
		out[u] = ok
	}
	return out, nil
}

// stoppedUnits is the set of installation units this run has stopped.
func (e *Env) stoppedUnits(sha string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, u := range installUnits {
		ok, _, err := e.readStep(stopStepFor(u), "done", sha)
		if err != nil {
			return nil, err
		}
		out[u] = ok
	}
	return out, nil
}

// ---------- apply ----------

type ArchivedEntry struct {
	Source          string `json:"source"`
	Target          string `json:"target"`
	Present         bool   `json:"present"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
}

type DumpRecord struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	ListSHA   string `json:"list_sha256"`
	Tables    int    `json:"tables"`
	TableData int    `json:"table_data"`
}

type Receipt struct {
	Version              int                 `json:"version"`
	Scope                string              `json:"scope"`
	Installation         string              `json:"installation"`
	VMUUID               string              `json:"vm_uuid"`
	BootID               string              `json:"boot_id"`
	ManifestSHA256       string              `json:"manifest_sha256"`
	InstallJournalSHA256 string              `json:"install_journal_sha256"`
	Revocation           string              `json:"revocation"`
	NodeRevoked          bool                `json:"node_revoked"`
	CPAccount            AccountSpec         `json:"control_plane_account"`
	Decision             *RevocationDecision `json:"revocation_decision,omitempty"`
	ControlPlane         ControlPlaneState   `json:"control_plane_at_plan"`
	StoppedUnits         []string            `json:"stopped_units"`
	ForwardingSnapshot   json.RawMessage     `json:"forwarding_snapshot"`
	DatabaseDump         DumpRecord          `json:"database_dump"`
	Database             string              `json:"database"`
	DatabasePresent      bool                `json:"database_present"`
	SSHDReloaded         bool                `json:"sshd_reloaded"`
	SSHDOthersUnchanged  bool                `json:"sshd_other_accounts_unchanged"`
	Archived             []ArchivedEntry     `json:"archived"`
	Anchors              []string            `json:"anchors"`
	AccountsRemoved      []string            `json:"accounts_removed"`
	ServicesAbsent       bool                `json:"services_absent"`
	InstallPathsAbsent   bool                `json:"install_paths_absent"`
	ListenerAbsent       bool                `json:"listener_absent"`
	ForwardingRemoved    bool                `json:"forwarding_removed"`
	LeftInPlace          map[string]string   `json:"left_in_place"`
	RunningServicesAdded []string            `json:"unrelated_running_services_added"`
	RuntimeAcceptance    bool                `json:"runtime_acceptance"`
	IndependentCheck     string              `json:"independent_observation"`
	// RunningServicesIdleExited are the plan-time services the teardown
	// never acted on that had exited by themselves cleanly by finish
	// (idleexit.Verdict). Omitted when empty, so such a receipt is
	// byte-identical to one written before the field existed.
	RunningServicesIdleExited []string `json:"unrelated_running_services_idle_exited,omitempty"`
	// M5 is the r4 part (absent for r2/r3 receipts).
	M5 *M5Receipt `json:"m5,omitempty"`
}

// Apply runs every journaled step. It is safe to re-run after interruption:
// completed steps are re-verified, and a step with an intent but no
// completion continues only from a recognized state.
func (e *Env) Apply(ctx context.Context, sha string) (*Receipt, error) {
	// A binary whose M5 values are not all pinned applies nothing, even over
	// a manifest another binary planned (its plan refused before any write).
	if err := m5Unpinned(); err != nil {
		return nil, err
	}
	if err := e.prepareState(); err != nil {
		return nil, err
	}
	l, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	coldLoop = ""
	m, err := e.loadManifest(sha)
	if err != nil {
		return nil, err
	}
	if m.M5 != nil && m.M5.Cold != nil {
		// The post-reset form's read-only attach (m5_cold.go).
		coldLoop = m.M5.Cold.LoopDevice
	}
	cp := m.CPAccount
	e.cp = &cp
	steps := e.path(StateDir + "/" + stepsDirName)
	if ok, err := exists(steps); err != nil {
		return nil, err
	} else if !ok {
		if err = os.Mkdir(steps, 0o700); err != nil {
			return nil, err
		}
		if err = syncDir(e.path(StateDir)); err != nil {
			return nil, err
		}
	}
	if r, err := e.inventoryRoot(StateDir + "/" + stepsDirName); err != nil || r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 {
		return nil, errors.New("unsafe teardown journal directory")
	}
	// The staged step-03 vmctl the manifest binds must still be the planned
	// file before apply stops anything; step 03 checks it again before it
	// runs (m5_staged_vmctl.go).
	if m.M5 != nil && m.M5.RecoverVMCTL != nil {
		done, _, err := e.readStep(stepForwarding, "done", sha)
		if err != nil {
			return nil, err
		}
		if !done {
			if _, _, err = e.recoverVMCTL(m); err != nil {
				return nil, fmt.Errorf("%s: %w", stepForwarding, err)
			}
		}
	}
	if err = e.stepRecheck(ctx, m, sha); err != nil {
		return nil, fmt.Errorf("%s: %w", stepRecheck, err)
	}
	for _, u := range []string{NodeUnit, HelperUnit} {
		if err = e.stepStopService(ctx, m, sha, u); err != nil {
			return nil, fmt.Errorf("%s: %w", stopStepFor(u), err)
		}
	}
	if m5Abandon() != nil && coldForm() == nil {
		// The w5ppp-i5 staged allocation's release (02n), before 02q moves
		// anything (m5_abandon_staged.go).
		if err = e.stepStagedReleaseRun(ctx, m, sha); err != nil {
			return nil, fmt.Errorf("%s: %w", stepStagedRelease, err)
		}
		// The post-reset form moves nothing: its lab filesystem is mounted
		// read-only (m5_cold.go).
		if err = e.stepAbandonQuarantine(ctx, m, sha); err != nil {
			return nil, fmt.Errorf("%s: %w", stepQuarantine, err)
		}
	}
	fwd, err := e.stepForwarding(ctx, m, sha)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", stepForwarding, err)
	}
	if err = e.stepNetworkStop(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", stepNetworkStop, err)
	}
	if err = e.stepStopService(ctx, m, sha, CPUnit); err != nil {
		return nil, fmt.Errorf("%s: %w", stepCPStop, err)
	}
	settled, err := e.stepSettled(ctx, m, sha, fwd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", stepSettled, err)
	}
	dump, err := e.stepDump(ctx, m, sha, fwd.Snapshot)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", stepDump, err)
	}
	if m5Abandon() != nil {
		// Abandon: every archive precedes every removal (the lab
		// filesystem copy before the database drop).
		if err = e.stepAnchorsCreate(ctx, m, sha, fwd); err != nil {
			return nil, fmt.Errorf("%s: %w", stepAnchors, err)
		}
		if _, err = e.stepLabArchive(ctx, m, sha, fwd, settled); err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabArchive, err)
		}
	}
	if err = e.stepDatabase(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", stepDatabase, err)
	}
	if m5() != nil {
		if err = e.stepAnchorsCreate(ctx, m, sha, fwd); err != nil {
			return nil, fmt.Errorf("%s: %w", stepAnchors, err)
		}
		if _, err = e.stepLabArchive(ctx, m, sha, fwd, settled); err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabArchive, err)
		}
		if m.M5.Cold == nil || m.M5.Cold.Loss == nil {
			// The accept-loss route mounted and attached nothing: no 09b, no
			// 09c (m5_cold_loss.go).
			if err = e.stepLabUnmount(ctx, m, sha, fwd); err != nil {
				return nil, fmt.Errorf("%s: %w", stepLabUnmount, err)
			}
			if err = e.stepLabDetach(ctx, m, sha, fwd); err != nil {
				return nil, fmt.Errorf("%s: %w", stepLabDetach, err)
			}
		}
		if _, err = e.stepLabImage(ctx, m, sha, fwd); err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabImage, err)
		}
		if _, err = e.stepLabDirs(ctx, m, sha, fwd); err != nil {
			return nil, fmt.Errorf("%s: %w", stepLabDirs, err)
		}
	}
	archived, reloaded, err := e.stepArchive(ctx, m, sha, fwd, settled)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	if err = e.stepUnitsUnloaded(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", stepUnitsUnloaded, err)
	}
	for _, a := range Accounts(m.CPAccount) {
		if err = e.stepAccount(ctx, m, sha, fwd.Snapshot, a); err != nil {
			return nil, fmt.Errorf("%s: %w", accountStep(a.Name), err)
		}
	}
	return e.finish(ctx, m, sha, fwd, dump, archived, reloaded)
}

func (e *Env) guardStep(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) error {
	st, err := e.stoppedUnits(sha)
	if err != nil {
		return err
	}
	stopping, err := e.stoppingUnits(sha)
	if err != nil {
		return err
	}
	if err = e.setStagedAllowance(m, sha); err != nil {
		return err
	}
	if err = e.guard(ctx, m, st, stopping, fwd); err != nil {
		return err
	}
	if m5() != nil {
		if err = e.m5Guard(ctx, m, sha); err != nil {
			return err
		}
		if err = e.transitioningGuard(ctx, m, sha); err != nil {
			return err
		}
		if err = e.coldGuard(ctx, m); err != nil {
			return err
		}
		return e.deadNodeGuard(ctx, m, sha)
	}
	return nil
}

// stepRecheck re-reads the typed control-plane state before anything stops:
// it must still equal the reviewed plan.
func (e *Env) stepRecheck(ctx context.Context, m *Manifest, sha string) error {
	if ok, _, err := e.readStep(stepRecheck, "done", sha); err != nil || ok {
		return err
	}
	if err := e.guardStep(ctx, m, sha, nil); err != nil {
		return err
	}
	if _, err := e.verifyEntries(m, nil); err != nil {
		return err
	}
	if err := e.checkLinks(m); err != nil {
		return err
	}
	if err := e.recheckHeldForwarding(ctx, m); err != nil {
		return err
	}
	if err := e.recheckStagedForwarding(ctx, m); err != nil {
		return err
	}
	if err := e.recheckColdForwarding(ctx, m); err != nil {
		return err
	}
	cp, err := e.recheckControlPlane(ctx, m)
	if err != nil {
		return err
	}
	return e.writeStep(stepRecheck, "done", sha, cp, false)
}

// recheckControlPlane re-reads the read-only typed workload snapshot and
// requires it to equal the reviewed plan.
func (e *Env) recheckControlPlane(ctx context.Context, m *Manifest) (ControlPlaneState, error) {
	probe := &Manifest{Revocation: m.Revocation}
	if err := e.checkControlPlane(ctx, probe); err != nil {
		return ControlPlaneState{}, err
	}
	if !reflect.DeepEqual(probe.ControlPlane, m.ControlPlane) || !reflect.DeepEqual(probe.Catalog.RoleDatabases, m.Catalog.RoleDatabases) {
		return ControlPlaneState{}, errors.New("control-plane state changed since plan")
	}
	if m.M5 != nil {
		h, err := e.m5Host()
		if err != nil {
			return ControlPlaneState{}, err
		}
		t, err := h.TransitionState(ctx)
		if err != nil {
			return ControlPlaneState{}, err
		}
		if t != m.M5.Transition {
			return ControlPlaneState{}, errors.New("transition lifecycle state changed since plan")
		}
		if m.M5.Abandon != nil {
			if err = e.recheckAbandon(ctx, m); err != nil {
				return ControlPlaneState{}, err
			}
		}
	}
	return probe.ControlPlane, nil
}

// verifyServiceGone requires the unit stopped, no process of its identity or
// cgroup, no cgroup residue and no runtime directory.
func (e *Env) verifyServiceGone(ctx context.Context, unit string) error {
	u, err := e.Host.Unit(ctx, unit)
	if err != nil {
		return err
	}
	if u.ActiveState == "failed" && u.MainPID == 0 && u.LoadState == "loaded" {
		if err = e.Host.Systemctl(ctx, "reset-failed", unit); err != nil {
			return err
		}
		if u, err = e.Host.Unit(ctx, unit); err != nil {
			return err
		}
	}
	if !stopped(u) || (u.LoadState != "loaded" && u.LoadState != "not-found") {
		return fmt.Errorf("%s not stopped: %s/%s pid %d", unit, u.ActiveState, u.SubState, u.MainPID)
	}
	// Exe and command line do not depend on the helper delegation; the
	// unit cgroup check below covers the delegated children too.
	id := serviceIdentities(e.cpAccount(), false)[unit]
	cg := "/system.slice/" + unit
	procs, err := e.Host.Processes()
	if err != nil {
		return err
	}
	for _, p := range procs {
		// The node and helper share one executable, so they are told apart
		// by their exact command line rather than by the executable alone.
		if cgroupUnder(p.Cgroup, cg) || (p.Exe == id.Exe && reflect.DeepEqual(p.Cmdline, id.Cmdline)) || (unit == CPUnit && p.Exe == ControlPlaneExe) {
			return fmt.Errorf("%s process %d remains", unit, p.PID)
		}
	}
	if _, residue, err := e.Host.CgroupResidue(cg); err != nil || residue {
		return fmt.Errorf("%s cgroup residue remains", unit)
	}
	switch unit {
	case HelperUnit:
		if ok, err := exists(e.path(HelperRuntimeDir)); err != nil || ok {
			return errors.New("helper runtime directory remains")
		}
	case NodeUnit:
		if ok, err := exists(e.path(NodeCredentials)); err != nil || ok {
			return errors.New("node credentials directory remains")
		}
	case CPUnit:
		if on, err := e.Host.Listening(CPPort); err != nil || on {
			return errors.New("control-plane port still listening")
		}
	}
	return nil
}

func (e *Env) stepStopService(ctx context.Context, m *Manifest, sha, unit string) error {
	step := stopStepFor(unit)
	if ok, _, err := e.readStep(step, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		return e.verifyServiceGone(ctx, unit)
	}
	if err := e.guardStep(ctx, m, sha, nil); err != nil {
		return err
	}
	u, err := e.unitIs(ctx, unit, func(u UnitState) bool { return loadedFrom(unit)(u) && stopIsolated(u) })
	if err != nil {
		return err
	}
	if _, err = e.pinnedUnit(m, unit); err != nil {
		return err
	}
	if err = e.writeStep(step, "intent", sha, m.Services[unit], true); err != nil {
		return err
	}
	if u.ActiveState != "inactive" {
		if err = e.fault(step + ":before-stop"); err != nil {
			return err
		}
		if err = e.Host.Systemctl(ctx, "stop", unit); err != nil {
			return err
		}
		if err = e.fault(step + ":after-stop"); err != nil {
			return err
		}
	}
	done := map[string]string{"unit": unit, "state": "inactive"}
	if m5() != nil && unit == HelperUnit {
		form, err := e.helperClose(ctx, sha)
		if err != nil {
			return err
		}
		done["helper_close"] = form
	}
	if err = e.verifyServiceGone(ctx, unit); err != nil {
		return err
	}
	if err = e.fault(step + ":after-gone"); err != nil {
		return err
	}
	st, err := e.stoppedUnits(sha)
	if err != nil {
		return err
	}
	st[unit] = true
	allowed, err := e.liveServices(ctx, m.Services, st, nil, m.Revocation == RevocationRevoked)
	if err != nil {
		return err
	}
	// The w3pp-e4 live VMM is still allowed after the node stop; after the
	// helper stop (st[HelperUnit]) it must be gone.
	if _, err = e.liveVMMGuard(m, st, nil, allowed); err != nil {
		return err
	}
	if err = e.processGuard(allowed); err != nil {
		return err
	}
	return e.writeStep(step, "done", sha, done, false)
}

// pinnedUnit requires a unit file to be byte-identical to the plan.
func (e *Env) pinnedUnit(m *Manifest, unit string) (Record, error) {
	for _, en := range m.Entries {
		if en.Source == UnitDir+"/"+unit {
			r, err := e.fileRecord(en.Source, e.rootOnly())
			if err != nil {
				return r, err
			}
			if r != en.Inventory["."] {
				return r, fmt.Errorf("unit file changed since plan: %s", unit)
			}
			return r, nil
		}
	}
	return Record{}, errors.New("unit entry missing")
}

type forwardingResult struct {
	Snapshot json.RawMessage `json:"snapshot"`
	Journal  Inventory       `json:"network_journal"`
}

func (e *Env) verifyVMCTL() error {
	r, err := e.pinnedFile(VMCTL, VMCTLSHA256)
	if err != nil {
		return err
	}
	if r.Mode&0o111 == 0 {
		return errors.New("pinned vmctl is not executable")
	}
	for p := filepath.Dir(VMCTL); p != "/"; p = filepath.Dir(p) {
		d, err := e.inventoryRoot(p)
		if err != nil || d.UID != e.RootUID || d.Mode&0o022 != 0 {
			return fmt.Errorf("pinned vmctl ancestor is not root-protected: %s", p)
		}
	}
	return nil
}

func (e *Env) stepForwarding(ctx context.Context, m *Manifest, sha string) (forwardingResult, error) {
	if m.M5 != nil && m.M5.Cold != nil {
		return e.stepForwardingCold(ctx, m, sha)
	}
	var res forwardingResult
	if ok, detail, err := e.readStep(stepForwarding, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &res)
		}
		return res, err
	}
	if m5Abandon() != nil {
		if err := e.requireDone(sha, stepQuarantine); err != nil {
			return res, err
		}
	}
	intent, _, err := e.readStep(stepForwarding, "intent", sha)
	if err != nil {
		return res, err
	}
	if err = e.guardStep(ctx, m, sha, nil); err != nil {
		return res, err
	}
	for _, u := range []string{NodeUnit, HelperUnit} {
		if _, err = e.unitIs(ctx, u, func(s UnitState) bool { return loadedFrom(u)(s) && stopped(s) }); err != nil {
			return res, err
		}
	}
	if err = e.verifyVMCTL(); err != nil {
		return res, err
	}
	// The vmctl step 03 executes: the installed one, or the staged one the
	// manifest binds (m5_staged_vmctl.go), re-verified here on every run.
	exe, exeSHA, err := e.recoverVMCTL(m)
	if err != nil {
		return res, err
	}
	run := true
	if intent {
		if _, rbErr := e.Host.ForwardingRolledBack(ctx); rbErr == nil {
			run = false
		} else if prepErr := e.Host.ForwardingPrepared(ctx); prepErr != nil {
			return res, fmt.Errorf("interrupted forwarding rollback is neither prepared nor rolled back; coordinator review required: %w", rbErr)
		}
	} else {
		if err = e.Host.ForwardingPrepared(ctx); err != nil {
			return res, fmt.Errorf("same-boot forwarding preparation not verified: %w", err)
		}
		intentDetail := map[string]string{"config": NetworkConfig, "vmctl_sha256": exeSHA, "boot_id": BootID}
		if exe != VMCTL {
			intentDetail["vmctl"] = exe
		}
		if err = e.writeStep(stepForwarding, "intent", sha, intentDetail, true); err != nil {
			return res, err
		}
	}
	if run {
		if err = e.Host.RuntimeDrained(ctx); err != nil {
			return res, fmt.Errorf("runtime drain verifier refused: %w", err)
		}
		if err = e.fault("forwarding:before-recover"); err != nil {
			return res, err
		}
		out, err := e.Host.NetworkRecover(ctx, exe)
		if err != nil {
			return res, err
		}
		var status map[string]string
		if err = json.Unmarshal(bytes.TrimSpace(out), &status); err != nil || len(status) != 2 || status["status"] != "rolled_back" || status["scope"] != "owned_same_boot_forwarding" {
			return res, errors.New("unexpected network-recover result")
		}
		if err = e.fault("forwarding:after-recover"); err != nil {
			return res, err
		}
	}
	if res.Snapshot, err = e.Host.ForwardingRolledBack(ctx); err != nil {
		return res, err
	}
	if err = e.checkNetworkAbsence(ctx); err != nil {
		return res, err
	}
	plan := planNetworkJournal(m)
	if res.Journal, err = e.inventory(NetworkJournal, e.rootOnly(), false); err != nil {
		return res, err
	}
	extra := map[string]bool{BootID + "/rollback.json": true, BootID + "/rolled-back.json": true}
	for k, r := range res.Journal {
		if extra[k] {
			if r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 {
				return res, errors.New("rollback journal record is not private")
			}
		} else if plan[k] != r {
			return res, fmt.Errorf("network journal changed beyond rollback: %s", k)
		}
	}
	if len(res.Journal) != len(plan)+len(extra) {
		return res, errors.New("network journal is not exactly the rolled-back journal")
	}
	return res, e.writeStep(stepForwarding, "done", sha, res, false)
}

func (e *Env) stepNetworkStop(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) error {
	if ok, _, err := e.readStep(stepNetworkStop, "done", sha); err != nil || ok {
		return err
	}
	if err := e.guardStep(ctx, m, sha, fwd); err != nil {
		return err
	}
	if _, err := e.pinnedUnit(m, NetworkUnit); err != nil {
		return err
	}
	u, err := e.unitIs(ctx, NetworkUnit, func(u UnitState) bool {
		return loadedFrom(NetworkUnit)(u) && u.ExecStop == "" && u.MainPID == 0 && ((u.ActiveState == "active" && u.SubState == "exited") || u.ActiveState == "inactive") && stopIsolated(u)
	})
	if err != nil {
		return err
	}
	if err = e.writeStep(stepNetworkStop, "intent", sha, map[string]string{"unit": NetworkUnit}, true); err != nil {
		return err
	}
	if u.ActiveState != "inactive" {
		if err = e.Host.Systemctl(ctx, "stop", NetworkUnit); err != nil {
			return err
		}
	}
	if _, err = e.unitIs(ctx, NetworkUnit, func(u UnitState) bool { return loadedFrom(NetworkUnit)(u) && stopped(u) }); err != nil {
		return err
	}
	if err = e.guardStep(ctx, m, sha, fwd); err != nil {
		return err
	}
	return e.writeStep(stepNetworkStop, "done", sha, map[string]string{"unit": NetworkUnit, "state": "inactive"}, false)
}

// ---------- database ----------

var (
	tocTable     = regexp.MustCompile(`^\d+; \d+ \d+ TABLE public (\S+) `)
	tocTableData = regexp.MustCompile(`^\d+; \d+ \d+ TABLE DATA public (\S+) `)
)

type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n+int64(len(p)) > maxDumpBytes {
		return 0, errors.New("database dump exceeds bound")
	}
	l.n += int64(len(p))
	return l.w.Write(p)
}

// verifyDump checks the custom-format header and that the archive's table
// of contents holds every public table with its data.
func (e *Env) verifyDump(ctx context.Context, m *Manifest, logical string) (DumpRecord, error) {
	d := DumpRecord{Path: logical}
	r, err := e.fileRecord(logical, e.rootOnly())
	if err != nil {
		return d, err
	}
	d.SHA256, d.Size = r.SHA256, r.Size
	f, err := openNoFollow(e.path(logical))
	if err != nil {
		return d, err
	}
	head := make([]byte, 5)
	_, err = io.ReadFull(f, head)
	f.Close()
	if err != nil || string(head) != "PGDMP" {
		return d, errors.New("database dump is not a custom-format archive")
	}
	list, err := e.Host.DumpList(ctx, e.path(logical))
	if err != nil {
		return d, err
	}
	d.ListSHA = digest(list)
	tables, data := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(string(list), "\n") {
		if g := tocTable.FindStringSubmatch(line); g != nil {
			tables[g[1]] = true
		}
		if g := tocTableData.FindStringSubmatch(line); g != nil {
			data[g[1]] = true
		}
	}
	d.Tables, d.TableData = len(tables), len(data)
	if d.Tables != m.ControlPlane.PublicTables || !data["nodes"] || !data["machines"] || !data["machine_reservations"] {
		return d, fmt.Errorf("database dump table of contents differs: %d tables, catalog has %d", d.Tables, m.ControlPlane.PublicTables)
	}
	if ok, _ := exists(e.path(logical)); !ok {
		return d, errors.New("database dump disappeared")
	}
	again, err := e.fileRecord(logical, e.rootOnly())
	if err != nil || again != r {
		return d, errors.New("database dump changed while verifying")
	}
	return d, nil
}

func (e *Env) stepDump(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) (DumpRecord, error) {
	final, partial := StateDir+"/"+dumpName, StateDir+"/"+dumpPartialName
	var done DumpRecord
	if ok, detail, err := e.readStep(stepDump, "done", sha); err != nil || ok {
		if err != nil {
			return done, err
		}
		if err = json.Unmarshal(detail, &done); err != nil {
			return done, err
		}
		r, err := e.fileRecord(final, e.rootOnly())
		if err != nil || r.SHA256 != done.SHA256 || r.Mode != 0o400 {
			return done, errors.New("archived database dump differs from its completion record")
		}
		return done, nil
	}
	if err := e.guardStep(ctx, m, sha, fwd); err != nil {
		return done, err
	}
	cat, err := e.Host.Catalog(ctx)
	if err != nil {
		return done, err
	}
	if !cat.DatabaseExists || cat.DatabaseOwner != DatabaseRole || cat.Connections != 0 {
		return done, errors.New("database must exist, be owned by the dedicated role and have no connections")
	}
	intent, _, err := e.readStep(stepDump, "intent", sha)
	if err != nil {
		return done, err
	}
	if ok, err := exists(e.path(final)); err != nil || (ok && !intent) {
		return done, errors.New("unrecorded database dump exists")
	}
	if !intent {
		if err = e.writeStep(stepDump, "intent", sha, map[string]string{"database": DatabaseName, "path": final}, true); err != nil {
			return done, err
		}
	}
	if ok, _ := exists(e.path(final)); ok {
		// Interrupted after the final rename: verify, then complete.
		if r, err := e.fileRecord(final, e.rootOnly()); err != nil || r.Mode != 0o400 {
			return done, errors.New("unrecognized database dump state")
		}
	} else {
		if ok, _ := exists(e.path(partial)); ok {
			// Our own partial file: still being written (0600), or made
			// read-only just before an interrupted final rename (0400).
			r, err := e.fileRecord(partial, e.rootOnly())
			if err != nil || (r.Mode != 0o600 && r.Mode != 0o400) {
				return done, errors.New("foreign partial database dump")
			}
			if err = os.Remove(e.path(partial)); err != nil {
				return done, err
			}
		}
		f, err := os.OpenFile(e.path(partial), os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, 0o600)
		if err != nil {
			return done, err
		}
		err = e.Host.DumpDatabase(ctx, &limitWriter{w: f})
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return done, err
		}
		if err = e.fault("dump:after-write"); err != nil {
			return done, err
		}
		if _, err = e.verifyDump(ctx, m, partial); err != nil {
			return done, err
		}
		if err = os.Chmod(e.path(partial), 0o400); err != nil {
			return done, err
		}
		if err = e.fault("dump:after-chmod"); err != nil {
			return done, err
		}
		if err = e.Rename(e.path(partial), e.path(final)); err != nil {
			return done, err
		}
		if err = syncDir(e.path(StateDir)); err != nil {
			return done, err
		}
	}
	if done, err = e.verifyDump(ctx, m, final); err != nil {
		return done, err
	}
	return done, e.writeStep(stepDump, "done", sha, done, false)
}

func (e *Env) stepDatabase(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) error {
	if ok, _, err := e.readStep(stepDatabase, "done", sha); err != nil || ok {
		return err
	}
	if ok, _, err := e.readStep(stepDump, "done", sha); err != nil || !ok {
		return errors.New("database dump has not completed")
	}
	if m5Abandon() != nil {
		if err := e.requireDone(sha, stepLabArchive); err != nil {
			return err
		}
	}
	if err := e.guardStep(ctx, m, sha, fwd); err != nil {
		return err
	}
	cat, err := e.Host.Catalog(ctx)
	if err != nil {
		return err
	}
	if m.Database == DatabaseKeep {
		if !cat.DatabaseExists || !cat.RoleExists || cat.DatabaseOwner != DatabaseRole {
			return errors.New("kept database or role changed")
		}
		return e.writeStep(stepDatabase, "done", sha, map[string]string{"action": "keep", "database": DatabaseName, "role": DatabaseRole}, false)
	}
	intent, _, err := e.readStep(stepDatabase, "intent", sha)
	if err != nil {
		return err
	}
	if !intent {
		if !reflect.DeepEqual(cat.RoleDatabases, m.Catalog.RoleDatabases) || cat.DatabaseOwner != DatabaseRole || cat.RolePrivileged || len(cat.RoleMembership) != 0 {
			return errors.New("database catalog changed since plan")
		}
		if err = e.writeStep(stepDatabase, "intent", sha, map[string]string{"action": "drop", "database": DatabaseName, "role": DatabaseRole}, true); err != nil {
			return err
		}
	}
	if cat.DatabaseExists {
		if cat.DatabaseOwner != DatabaseRole || cat.Connections != 0 {
			return errors.New("database owner or connections differ before drop")
		}
		if err = e.Host.DropDatabase(ctx, "database"); err != nil {
			return err
		}
		if err = e.fault("database:after-drop-database"); err != nil {
			return err
		}
		if cat, err = e.Host.Catalog(ctx); err != nil {
			return err
		}
	}
	if cat.DatabaseExists {
		return errors.New("database remains after drop")
	}
	if cat.RoleExists {
		if len(cat.RoleDatabases) != 0 || len(cat.RoleMembership) != 0 || cat.RolePrivileged {
			return errors.New("role owns other databases or memberships")
		}
		if err = e.Host.DropDatabase(ctx, "role"); err != nil {
			return err
		}
		if cat, err = e.Host.Catalog(ctx); err != nil {
			return err
		}
	}
	if cat.DatabaseExists || cat.RoleExists {
		return errors.New("database or role remains")
	}
	return e.writeStep(stepDatabase, "done", sha, map[string]string{"action": "drop", "database": DatabaseName, "role": DatabaseRole}, false)
}

// ---------- archive ----------

func (e *Env) expectedInventory(en ManifestEntry, fwd forwardingResult, settled map[string]Inventory) Inventory {
	switch en.Mutation {
	case forwardingRolled:
		return fwd.Journal
	case serviceState:
		return settled[en.Source]
	}
	return en.Inventory
}

// verifyEntries re-inventories every present entry. Entries written by the
// running services are only policy-checked (and shape-checked) and returned;
// all others must equal the plan (the network journal equals the plan before
// rollback and the rolled-back journal after it).
func (e *Env) verifyEntries(m *Manifest, fwd *forwardingResult) (map[string]Inventory, error) {
	settled := map[string]Inventory{}
	// Only the service-state trees are shape-checked here (the runtime root);
	// the receipt-bound hashes were checked at plan and the trees compared
	// with the plan inventory.
	rc := &Receipts{}
	rc.CP.Account.UID, rc.CP.Account.GID = m.CPAccount.UID, m.CPAccount.GID
	shapes := toolShapes(rc)
	for _, en := range m.Entries {
		if !en.Present {
			if ok, err := exists(e.path(en.Source)); err != nil || ok {
				return nil, fmt.Errorf("optional path appeared after plan: %s", en.Source)
			}
			continue
		}
		got, err := e.inventory(en.Source, e.entryPolicy(en.EntrySpec), en.Link)
		if err != nil {
			return nil, err
		}
		want := en.Inventory
		switch en.Mutation {
		case serviceState:
			if rules, ok := shapes[en.Source]; ok {
				if err = e.checkShape(en.Source, got, rules); err != nil {
					return nil, err
				}
			}
			settled[en.Source] = got
			continue
		case forwardingRolled:
			if fwd != nil {
				want = fwd.Journal
			}
		}
		if !reflect.DeepEqual(got, want) {
			return nil, fmt.Errorf("installation path changed since plan: %s", en.Source)
		}
	}
	if m.M5 != nil && m.M5.Cold != nil && m.M5.Cold.Loss != nil {
		// The accept-loss route: the mount point stays the empty directory
		// plan bound; nothing of the lab filesystem is settled or archived.
		got, err := e.inventory(labMount(), e.labPolicy(), false)
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(got, m.M5.LabFS) {
			return nil, errors.New("the lab mount point changed since plan (the accept-loss route mounts nothing there)")
		}
	} else if m.M5 != nil {
		// The lab filesystem is written by the services until they stop:
		// settled like the node state, shape-checked, its installer journal
		// equal to the plan.
		got, _, err := e.labInventory(m.M5.Abandon)
		if err != nil {
			return nil, err
		}
		if err = e.m5CheckLabFS(got, m.M5.LabFS); err != nil {
			return nil, err
		}
		for k, r := range m.M5.LabFS {
			if under(k, "service-install") && got[k] != r {
				return nil, fmt.Errorf("installer journal on the lab filesystem changed since plan: %s", k)
			}
		}
		for k := range got {
			if _, ok := m.M5.LabFS[k]; under(k, "service-install") && !ok {
				return nil, fmt.Errorf("installer journal on the lab filesystem changed since plan: %s", k)
			}
		}
		if m.M5.Cold != nil && !reflect.DeepEqual(got, m.M5.LabFS) {
			// Mounted read-only and nothing running: nothing may differ.
			return nil, errors.New("the read-only lab filesystem changed since plan")
		}
		settled[labMount()] = got
	}
	return settled, nil
}

// stepSettled runs once every installation service has stopped and owned
// forwarding is rolled back: it records the settled service-state trees and
// refuses any other drift before the database step and before any rename.
func (e *Env) stepSettled(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) (map[string]Inventory, error) {
	settled := map[string]Inventory{}
	if ok, detail, err := e.readStep(stepSettled, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &settled)
		}
		return settled, err
	}
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, err
	}
	if err := e.requireStoppedUnits(ctx); err != nil {
		return nil, err
	}
	// The control plane served requests until 05-cp-stop, after the
	// 00-workload-recheck: its typed state must still equal the plan before
	// the database is dumped (and possibly dropped) and anything is moved.
	if _, err := e.recheckControlPlane(ctx, m); err != nil {
		return nil, err
	}
	settled, err := e.verifyEntries(m, &fwd)
	if err != nil {
		return nil, err
	}
	if err = e.checkLinks(m); err != nil {
		return nil, err
	}
	return settled, e.writeStep(stepSettled, "done", sha, settled, false)
}

// ensureAnchor creates (or, with dry, only verifies) one archive anchor
// through a temporary owned name so an interrupted creation is recognizable.
func (e *Env) ensureAnchor(anchor, sha string, dry bool) error {
	owner := map[string]string{"archive_id": ArchiveID, "manifest_sha256": sha}
	check := func(dir string, requireOwner bool) error {
		r, err := e.inventoryRoot(dir)
		if err != nil {
			return err
		}
		if r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 {
			return fmt.Errorf("unsafe archive anchor %s", dir)
		}
		ok, err := exists(e.path(dir + "/" + anchorOwnerName))
		if err != nil {
			return err
		}
		if !ok {
			if requireOwner {
				return fmt.Errorf("archive anchor without owner record %s", dir)
			}
			return nil
		}
		var got map[string]string
		if err = e.readPrivate(dir+"/"+anchorOwnerName, &got); err != nil {
			return err
		}
		if !reflect.DeepEqual(got, owner) {
			return fmt.Errorf("foreign archive anchor %s", dir)
		}
		return nil
	}
	if ok, err := exists(e.path(anchor)); err != nil {
		return err
	} else if ok {
		return check(anchor, true)
	}
	tmp := anchor + anchorCreating
	if ok, err := exists(e.path(tmp)); err != nil {
		return err
	} else if ok {
		if err = check(tmp, false); err != nil {
			return err
		}
		names, err := readNames(e.path(tmp))
		if err != nil {
			return err
		}
		if len(names) > 1 || (len(names) == 1 && names[0] != anchorOwnerName) {
			return fmt.Errorf("foreign content in creating anchor %s", tmp)
		}
		if dry {
			return nil
		}
	} else if dry {
		return nil
	} else {
		if err = os.Mkdir(e.path(tmp), 0o700); err != nil {
			return err
		}
		if err = os.Chmod(e.path(tmp), 0o700); err != nil {
			return err
		}
		if err = syncDir(e.path(filepath.Dir(tmp))); err != nil {
			return err
		}
	}
	if ok, _ := exists(e.path(tmp + "/" + anchorOwnerName)); !ok {
		if err := e.writeNew(tmp+"/"+anchorOwnerName, owner); err != nil {
			return err
		}
	}
	if err := e.fault("anchor:before-rename:" + anchor); err != nil {
		return err
	}
	if err := e.Rename(e.path(tmp), e.path(anchor)); err != nil {
		return err
	}
	if err := syncDir(e.path(filepath.Dir(anchor))); err != nil {
		return err
	}
	return check(anchor, true)
}

func (e *Env) requireStoppedUnits(ctx context.Context) error {
	for _, u := range installUnits {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool {
			return stopped(s) && ((s.LoadState == "loaded" && s.DropInPaths == "") || s.LoadState == "not-found")
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Env) stepArchive(ctx context.Context, m *Manifest, sha string, fwd forwardingResult, settled map[string]Inventory) ([]ArchivedEntry, bool, error) {
	var out []ArchivedEntry
	reloaded := false
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, false, err
	}
	if ok, _, err := e.readStep(stepDatabase, "done", sha); err != nil || !ok {
		return nil, false, errors.New("database step has not completed")
	}
	if err := e.requireStoppedUnits(ctx); err != nil {
		return nil, false, err
	}
	if err := e.checkLinks(m); err != nil {
		return nil, false, err
	}
	// Verify every not-yet-started move before the first rename.
	for i, en := range m.Entries {
		if !en.Present {
			continue
		}
		if ok, _, err := e.readStep(archiveStep(i), "intent", sha); err != nil {
			return nil, false, err
		} else if ok {
			continue
		}
		got, err := e.inventory(en.Source, e.entryPolicy(en.EntrySpec), en.Link)
		if err != nil {
			return nil, false, err
		}
		if !reflect.DeepEqual(got, e.expectedInventory(en, fwd, settled)) {
			return nil, false, fmt.Errorf("installation path changed since plan: %s", en.Source)
		}
		if ok, err := exists(e.path(en.Target)); err != nil || ok {
			return nil, false, fmt.Errorf("archive target already exists: %s", en.Target)
		}
		if err = e.checkPlacement(en.EntrySpec); err != nil {
			return nil, false, err
		}
	}
	if err := e.anchorsCreate(m, sha); err != nil {
		return nil, false, err
	}
	for i, en := range m.Entries {
		step := archiveStep(i)
		if !en.Present {
			if ok, err := exists(e.path(en.Source)); err != nil || ok {
				return nil, false, fmt.Errorf("optional path appeared after plan: %s", en.Source)
			}
			out = append(out, ArchivedEntry{Source: en.Source, Target: en.Target})
			continue
		}
		want := e.expectedInventory(en, fwd, settled)
		binding := map[string]any{"index": i, "source": en.Source, "target": en.Target, "inventory_sha256": digest(canonical(want))}
		out = append(out, ArchivedEntry{en.Source, en.Target, true, digest(canonical(want))})
		policy := e.entryPolicy(en.EntrySpec)
		verifyTarget := func() error {
			if ok, err := exists(e.path(en.Source)); err != nil || ok {
				return fmt.Errorf("archived source reappeared: %s", en.Source)
			}
			got, err := e.inventory(en.Target, policy, en.Link)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(got, want) {
				return fmt.Errorf("archived inode tree differs: %s", en.Target)
			}
			return nil
		}
		if ok, detail, err := e.readStep(step, "done", sha); err != nil {
			return nil, false, err
		} else if ok {
			if !bytes.Equal(detail, canonical(binding)) {
				return nil, false, fmt.Errorf("archive completion differs for %s", en.Source)
			}
			if err = verifyTarget(); err != nil {
				return nil, false, err
			}
			if en.Mutation == sshdFragment {
				_, d, err := e.readStep(sshdStep(), "done", sha)
				if err != nil {
					return nil, false, err
				}
				var r map[string]any
				if json.Unmarshal(d, &r) == nil {
					reloaded, _ = r["reloaded"].(bool)
				}
			}
			continue
		}
		intent, detail, err := e.readStep(step, "intent", sha)
		if err != nil {
			return nil, false, err
		}
		if intent && !bytes.Equal(detail, canonical(binding)) {
			return nil, false, fmt.Errorf("archive intent differs for %s", en.Source)
		}
		if err = e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
			return nil, false, err
		}
		srcOK, err := exists(e.path(en.Source))
		if err != nil {
			return nil, false, err
		}
		tgtOK, err := exists(e.path(en.Target))
		if err != nil {
			return nil, false, err
		}
		if !intent && (!srcOK || tgtOK) {
			return nil, false, fmt.Errorf("unrecorded archive state for %s", en.Source)
		}
		var sshdBefore map[string]any
		if en.Mutation == sshdFragment {
			if sshdBefore, err = e.sshdBefore(ctx, m, sha, srcOK); err != nil {
				return nil, false, err
			}
		}
		if srcOK {
			if tgtOK {
				return nil, false, fmt.Errorf("both archive source and target exist for %s", en.Source)
			}
			got, err := e.inventory(en.Source, policy, en.Link)
			if err != nil {
				return nil, false, err
			}
			if !reflect.DeepEqual(got, want) {
				return nil, false, fmt.Errorf("installation path changed since plan: %s", en.Source)
			}
			if err = e.checkPlacement(en.EntrySpec); err != nil {
				return nil, false, err
			}
			if !intent {
				if err = e.writeStep(step, "intent", sha, binding, true); err != nil {
					return nil, false, err
				}
			}
			if err = e.fault("archive:before-rename:" + en.Source); err != nil {
				return nil, false, err
			}
			if err = e.Rename(e.path(en.Source), e.path(en.Target)); err != nil {
				return nil, false, fmt.Errorf("exclusive archive rename refused for %s: %w", en.Source, err)
			}
			if err = syncDir(e.path(filepath.Dir(en.Source))); err != nil {
				return nil, false, err
			}
			if err = syncDir(e.path(filepath.Dir(en.Target))); err != nil {
				return nil, false, err
			}
			if err = e.fault("archive:after-rename:" + en.Source); err != nil {
				return nil, false, err
			}
		} else if !tgtOK {
			return nil, false, fmt.Errorf("archive source and target both missing for %s", en.Source)
		}
		if err = verifyTarget(); err != nil {
			return nil, false, err
		}
		if en.Mutation == sshdFragment {
			if reloaded, err = e.sshdAfter(ctx, m, sha, sshdBefore); err != nil {
				return nil, false, err
			}
		}
		if err = e.writeStep(step, "done", sha, binding, false); err != nil {
			return nil, false, err
		}
	}
	return out, reloaded, nil
}

// sshdBefore records the other accounts' effective settings while the
// fragment is still in place, or recovers the recorded value on resume.
func (e *Env) sshdBefore(ctx context.Context, m *Manifest, sha string, fragmentPresent bool) (map[string]any, error) {
	ok, detail, err := e.readStep(sshdStep(), "intent", sha)
	if err != nil {
		return nil, err
	}
	if ok {
		var rec map[string]any
		if err = json.Unmarshal(detail, &rec); err != nil {
			return nil, err
		}
		return rec, nil
	}
	if !fragmentPresent {
		return nil, errors.New("sshd fragment archived without a recorded comparison")
	}
	if err = e.runSSHDAtApply(ctx, m, sha, runSSHDBefore); err != nil {
		return nil, err
	}
	if err = e.Host.SSHDTest(ctx); err != nil {
		return nil, err
	}
	rec, err := e.sshdOthers(ctx)
	if err != nil {
		return nil, err
	}
	if err = e.writeStep(sshdStep(), "intent", sha, rec, true); err != nil {
		return nil, err
	}
	var norm map[string]any
	if err = json.Unmarshal(canonical(rec), &norm); err != nil {
		return nil, err
	}
	return norm, nil
}

// sshdAfter validates the configuration without the fragment, requires every
// other account's effective settings unchanged and reloads ssh only if it is
// running.
func (e *Env) sshdAfter(ctx context.Context, m *Manifest, sha string, before map[string]any) (bool, error) {
	if ok, detail, err := e.readStep(sshdStep(), "done", sha); err != nil || ok {
		var r map[string]any
		if err == nil {
			err = json.Unmarshal(detail, &r)
		}
		reloaded, _ := r["reloaded"].(bool)
		return reloaded, err
	}
	if err := e.runSSHDAtApply(ctx, m, sha, runSSHDAfter); err != nil {
		return false, err
	}
	if err := e.Host.SSHDTest(ctx); err != nil {
		return false, fmt.Errorf("sshd -t after fragment removal: %w", err)
	}
	after, err := e.sshdOthers(ctx)
	if err != nil {
		return false, err
	}
	var norm map[string]any
	if err = json.Unmarshal(canonical(after), &norm); err != nil {
		return false, err
	}
	if !reflect.DeepEqual(norm, before) {
		return false, errors.New("removing the fragment changed other accounts' effective sshd settings; coordinator review required")
	}
	u, err := e.Host.Unit(ctx, SSHUnit)
	if err != nil {
		return false, err
	}
	reload := u.ActiveState == "active"
	if m.M5 != nil && m.M5.Cold != nil {
		// The post-reset shape: an inactive ssh.service never ran on this
		// boot and is left stopped (its next start reads the configuration
		// without the fragment); only active/running reloads, and any other
		// state refuses (m5_cold_sshd.go).
		if reload, err = sshReloadCold(u); err != nil {
			return false, err
		}
	}
	reloaded := false
	if reload {
		if err = e.Host.Systemctl(ctx, "reload", SSHUnit); err != nil {
			return false, err
		}
		reloaded = true
	}
	return reloaded, e.writeStep(sshdStep(), "done", sha, map[string]any{"others_unchanged": true, "checks": norm["checks"], "reloaded": reloaded}, false)
}

func (e *Env) unitsNotFound(ctx context.Context) error {
	for _, u := range installUnits {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool { return s.LoadState == "not-found" && stopped(s) && s.FragmentPath == "" }); err != nil {
			return err
		}
	}
	return nil
}

func (e *Env) stepUnitsUnloaded(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) error {
	if ok, _, err := e.readStep(stepUnitsUnloaded, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		return e.unitsNotFound(ctx)
	}
	if err := e.guardStep(ctx, m, sha, fwd); err != nil {
		return err
	}
	if err := e.writeStep(stepUnitsUnloaded, "intent", sha, installUnits, true); err != nil {
		return err
	}
	if err := e.Host.Systemctl(ctx, "daemon-reload", ""); err != nil {
		return err
	}
	if err := e.unitsNotFound(ctx); err != nil {
		return err
	}
	return e.writeStep(stepUnitsUnloaded, "done", sha, map[string]bool{"not_found": true}, false)
}

func (e *Env) stepAccount(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage, spec AccountSpec) error {
	step := accountStep(spec.Name)
	want := expectedAccount(spec)
	if ok, _, err := e.readStep(step, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		a, err := e.Host.Account(ctx, spec)
		if err != nil || !a.absent() {
			return fmt.Errorf("account %s reappeared", spec.Name)
		}
		return nil
	}
	intent, _, err := e.readStep(step, "intent", sha)
	if err != nil {
		return err
	}
	if err = e.guardStep(ctx, m, sha, fwd); err != nil {
		return err
	}
	if spec.Name == ForwardUser {
		if _, residue, err := e.Host.CgroupResidue(fmt.Sprintf("/user.slice/user-%d.slice", ForwardUID)); err != nil || residue {
			return fmt.Errorf("forwarding account session remains (%s: close any operator control-plane tunnel and see 0 established SSH sessions first)", ForwardUser)
		}
	}
	if ok, err := exists(e.path(spec.Home)); err != nil || ok {
		return fmt.Errorf("account home %s exists", spec.Home)
	}
	a, err := e.Host.Account(ctx, spec)
	if err != nil {
		return err
	}
	if !intent {
		if !equalAccount(a, want) {
			return fmt.Errorf("account %s changed since plan", spec.Name)
		}
		if err = e.writeStep(step, "intent", sha, want, true); err != nil {
			return err
		}
	}
	if a.User != nil {
		if !equalAccount(a, want) {
			return fmt.Errorf("account %s changed since plan", spec.Name)
		}
		if err = e.Host.RemoveAccount(ctx, "user", spec.Name); err != nil {
			return err
		}
		if err = e.fault("account:after-userdel:" + spec.Name); err != nil {
			return err
		}
		if a, err = e.Host.Account(ctx, spec); err != nil {
			return err
		}
	}
	if a.User != nil || len(a.UIDNames) != 0 || len(a.PrimaryGroupUsers) != 0 || len(a.SubIDs) != 0 {
		return fmt.Errorf("user %s still present after userdel", spec.Name)
	}
	if a.Group != nil {
		if a.Group.GID != spec.GID || len(a.Group.Members) != 0 || !reflect.DeepEqual(a.GIDNames, []string{spec.Name}) {
			return fmt.Errorf("group %s changed", spec.Name)
		}
		if err = e.Host.RemoveAccount(ctx, "group", spec.Name); err != nil {
			return err
		}
		if a, err = e.Host.Account(ctx, spec); err != nil {
			return err
		}
	}
	if !a.absent() {
		return fmt.Errorf("account %s remains", spec.Name)
	}
	return e.writeStep(step, "done", sha, map[string]bool{"removed": true}, false)
}

func (e *Env) finish(ctx context.Context, m *Manifest, sha string, fwd forwardingResult, dump DumpRecord, archived []ArchivedEntry, reloaded bool) (*Receipt, error) {
	all := map[string]bool{}
	for _, u := range installUnits {
		all[u] = true
	}
	if err := e.guard(ctx, m, all, nil, fwd.Snapshot); err != nil {
		return nil, err
	}
	if err := e.deadNodeGuard(ctx, m, sha); err != nil {
		return nil, err
	}
	for _, u := range []string{CPUnit, NodeUnit, HelperUnit} {
		if err := e.verifyServiceGone(ctx, u); err != nil {
			return nil, err
		}
	}
	if err := e.unitsNotFound(ctx); err != nil {
		return nil, err
	}
	if links, err := e.unitLinks(); err != nil || len(links) != 0 {
		return nil, errors.New("unit links remain after archival")
	}
	for _, en := range m.Entries {
		if ok, err := exists(e.path(en.Source)); err != nil || ok {
			return nil, fmt.Errorf("installation path remains: %s", en.Source)
		}
	}
	var removed []string
	for _, spec := range Accounts(m.CPAccount) {
		a, err := e.Host.Account(ctx, spec)
		if err != nil || !a.absent() {
			return nil, fmt.Errorf("account %s remains", spec.Name)
		}
		removed = append(removed, spec.Name)
	}
	cat, err := e.Host.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	keep := m.Database == DatabaseKeep
	if cat.DatabaseExists != keep || cat.RoleExists != keep {
		return nil, errors.New("database presence differs from the reviewed choice")
	}
	if r, err := e.fileRecord(StateDir+"/"+dumpName, e.rootOnly()); err != nil || r.SHA256 != dump.SHA256 || r.Mode != 0o400 {
		return nil, errors.New("database dump differs from its completion record")
	}
	now, err := e.Host.RunningServices(ctx)
	if err != nil {
		return nil, err
	}
	// A plan-time service the teardown never acted on that is gone now must
	// have exited by itself cleanly (an on-demand daemon's idle exit, such as
	// fwupd.service); it is recorded, anything else refuses (LAB-56).
	idle, err := idleexit.Stopped(m.RunningServices, now, func(s string) bool { return all[s] }, func(s string) (idleexit.Observation, error) {
		return e.Host.ServiceExit(ctx, s)
	})
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, s := range now {
		have[s] = true
	}
	before := map[string]bool{}
	for _, s := range m.RunningServices {
		before[s] = true
	}
	for u := range all {
		if have[u] {
			return nil, errors.New("installation service running")
		}
	}
	added := []string{}
	for _, s := range now {
		if !before[s] {
			added = append(added, s)
		}
	}
	var anchors []string
	for _, a := range Anchors {
		if ok, _ := exists(e.path(a)); ok {
			anchors = append(anchors, a)
		}
	}
	var m5r *M5Receipt
	if m.M5 != nil {
		if m5r, err = e.m5Finish(ctx, m, sha); err != nil {
			return nil, err
		}
	}
	revoked := m.Revocation == RevocationRevoked
	r := &Receipt{M5: m5r,
		Version: ReceiptVersion, Scope: scope, Installation: ArchiveID, VMUUID: VMUUID, BootID: runBootID(), ManifestSHA256: sha, InstallJournalSHA256: m.Journal.SHA256,
		Revocation: m.Revocation, NodeRevoked: revoked, CPAccount: m.CPAccount, Decision: m.Decision, ControlPlane: m.ControlPlane, StoppedUnits: installUnits,
		ForwardingSnapshot: fwd.Snapshot, DatabaseDump: dump, Database: m.Database, DatabasePresent: keep, SSHDReloaded: reloaded,
		SSHDOthersUnchanged: true, Archived: archived, Anchors: anchors, AccountsRemoved: removed, ServicesAbsent: true,
		InstallPathsAbsent: true, ListenerAbsent: true, ForwardingRemoved: true, LeftInPlace: LeftInPlace, RunningServicesAdded: added, RunningServicesIdleExited: idle,
		RuntimeAcceptance: false,
		IndependentCheck:  "required: this receipt is the executor's own record, not an independent absence observation",
	}
	p := StateDir + "/" + receiptName
	if ok, err := exists(e.path(p)); err != nil {
		return nil, err
	} else if ok {
		var prior Receipt
		if err = e.readPrivate(p, &prior); err != nil {
			return nil, err
		}
		cmp := prior
		cmp.RunningServicesAdded, r.RunningServicesAdded = nil, nil
		cmp.RunningServicesIdleExited, r.RunningServicesIdleExited = nil, nil
		if !bytes.Equal(canonical(cmp), canonical(r)) {
			return nil, errors.New("existing teardown receipt differs")
		}
		return &prior, nil
	}
	if err = e.writeNew(p, r); err != nil {
		return nil, err
	}
	return r, nil
}

// anchorsCreate creates every archive anchor this run needs, once (09-anchors).
func (e *Env) anchorsCreate(m *Manifest, sha string) error {
	if ok, _, err := e.readStep(stepAnchors, "done", sha); err != nil {
		return err
	} else if !ok {
		needed := map[string]bool{}
		for _, en := range m.Entries {
			if en.Present {
				needed[filepath.Dir(en.Target)] = true
			}
		}
		if m.M5 != nil {
			needed[labDataAnchor()] = true
		}
		var list []string
		for _, a := range Anchors {
			if needed[a] {
				list = append(list, a)
			}
		}
		if err = e.writeStep(stepAnchors, "intent", sha, list, true); err != nil {
			return err
		}
		for _, dry := range []bool{true, false} {
			for _, a := range list {
				if err = e.noSymlinkAncestors(a); err != nil {
					return err
				}
				if err = e.ensureAnchor(a, sha, dry); err != nil {
					return err
				}
			}
		}
		if err = e.writeStep(stepAnchors, "done", sha, list, false); err != nil {
			return err
		}
	}
	return nil
}

// stepAnchorsCreate runs 09-anchors before the M5 lab filesystem steps,
// which copy into the data anchor; stepArchive then finds it done.
func (e *Env) stepAnchorsCreate(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) error {
	if ok, _, err := e.readStep(stepAnchors, "done", sha); err != nil || ok {
		return err
	}
	if err := e.requireDone(sha, m5BeforeLabArchive()); err != nil {
		return err
	}
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return err
	}
	if err := e.requireStoppedUnits(ctx); err != nil {
		return err
	}
	return e.anchorsCreate(m, sha)
}
