package m3teardown

import (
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
)

// Env binds the teardown to a filesystem root and host adapter. Production is
// Root "/" with root ownership; tests use a temporary root and a fake host.
type Env struct {
	Root    string
	RootUID uint32
	RootGID uint32
	Host    Host
	Rename  func(source, target string) error
	// MountID returns the statx mount identity of a path without following a
	// final symlink. A nil MountID refuses every move.
	MountID func(path string) (uint64, error)
	// Fault simulates interruption at named points in tests; nil in production.
	Fault func(point string) error
	// cp is the control-plane account as the installation's cp-prepare
	// receipt records it (plan) or as the reviewed manifest binds it (apply).
	cp *AccountSpec
	// liveHolder is the w3pp-e4 live VMM's PID while the latest guard
	// (liveVMMGuard) saw it alive exactly as planned, so before r4's helper
	// stop; 0 otherwise. A lab inventory taken then lets that process alone
	// hold the jail, as plan's does (labInventory).
	liveHolder int
	// stagedHeld is the w5ppp-i5 staged allocation's host objects the
	// network checks accept (plan, and every guard before 02n completes;
	// m5_abandon_staged.go); nil otherwise.
	stagedHeld *stagedAllowance
}

// cpAccount returns the bound control-plane account. Before plan has read
// the receipts no control-plane ID is trusted, so it is the zero account
// (ID 0 is root's, which every policy here allows anyway).
func (e *Env) cpAccount() AccountSpec {
	if e.cp == nil {
		return AccountSpec{}
	}
	return *e.cp
}

func Production(h Host) *Env {
	return &Env{Root: "/", Host: h, Rename: renameNoReplace, MountID: mountID}
}

func (e *Env) path(logical string) string {
	if e.Root == "/" {
		return logical
	}
	return filepath.Join(e.Root, logical)
}

func (e *Env) rootOnly() ownerPolicy {
	return ownerPolicy{uids: map[uint32]bool{e.RootUID: true}, gids: map[uint32]bool{e.RootGID: true}}
}

// entryPolicy is the owner policy for one allowlisted tree. Tool trees are
// additionally bound path by path by checkShape.
func (e *Env) entryPolicy(s EntrySpec) ownerPolicy {
	ids := func(extra ...uint32) map[uint32]bool {
		m := map[uint32]bool{e.RootUID: true}
		for _, id := range extra {
			m[id] = true
		}
		return m
	}
	switch {
	case s.Link || strings.HasPrefix(s.Source, UnitDir+"/"):
		return e.rootOnly()
	case s.Source == CPEtc:
		cp := e.cpAccount()
		return ownerPolicy{uids: ids(cp.UID), gids: map[uint32]bool{e.RootGID: true, cp.GID: true}}
	case s.Source == RuntimeRoot:
		return e.workspacePolicy()
	case s.Origin == OriginProduct:
		return ownerPolicy{uids: ids(NodeUID), gids: map[uint32]bool{e.RootGID: true, NodeGID: true}}
	case s.Origin == OriginHelper:
		// The REV_S5 console tail: the helper (User=root, Group=61002)
		// writes it, so root:61002 only (m5_console.go).
		return ownerPolicy{uids: ids(), gids: map[uint32]bool{NodeGID: true}}
	}
	return e.rootOnly()
}

func anyOwner() ownerPolicy { return ownerPolicy{any: true} }

func (e *Env) fault(point string) error {
	if e.Fault != nil {
		return e.Fault(point)
	}
	return nil
}

// ServiceIdentity is the exact process a running installation unit must have.
type ServiceIdentity struct {
	Unit      string   `json:"unit"`
	Exe       string   `json:"exe"`
	ExeSHA256 string   `json:"exe_sha256"`
	Cmdline   []string `json:"cmdline"`
	UID       uint32   `json:"uid"`
	GID       uint32   `json:"gid"`
	Cgroup    string   `json:"cgroup"`
}

func nodeAgentExe() string {
	if m5() != nil {
		if !m5HandoffRan() {
			// No handoff ran (W3c): the services still run release A.
			return helperAExe()
		}
		// After the handoff the services run release B.
		return helperBExe()
	}
	return ReleaseRoot + "/releases/" + NodeAgentSHA256 + "/node-agent"
}

// runningAgentSHA256 is the node-agent the node and helper services run.
func runningAgentSHA256() string {
	if m5() != nil {
		if !m5HandoffRan() {
			return m5().HelperA
		}
		return m5().HelperB
	}
	return NodeAgentSHA256
}

// HelperSupervisorCgroup is the one delegated child cgroup the helper moves
// its own main process into before it serves, when its installed
// configuration names the smoke profile. At the installed release f0544afa:
//   - internal/serviceinstall/apply.go:450 writes
//     "smoke_profile_file": HelperSmokeProfile into helper.json whenever the
//     service plan has a smoke profile (the 18 November plan has one);
//   - cmd/node-agent/helper.go:44-53 calls hostruntime.PrepareDelegatedCgroups
//     before localhelper.Serve when that key is set;
//   - internal/hostruntime/cgroup_linux.go:159-183 writes the helper's own PID
//     into <DelegatedCgroupRoot>/supervisor, and verifyDelegatedCgroups
//     (:198-206) refuses to serve unless /proc/self/cgroup is exactly
//     "0::/system.slice/agents-cloud-helper.service/supervisor".
//
// The helper unit has Delegate=cpu memory pids and runs as root, so it can
// do this. The node unit (User=61002, ProtectControlGroups=yes, no Delegate)
// and the control-plane unit (User=agents-cloud-cp, ProtectControlGroups=yes,
// no Delegate) cannot leave their unit cgroup, so they keep it exactly.
const (
	HelperSupervisorCgroup = "/system.slice/" + HelperUnit + "/supervisor"
	HelperSmokeProfile     = ConfigRoot + "/smoke-profile.json"
)

// serviceIdentities returns the exact identities. cp is the receipt-bound
// control-plane account. helperDelegated is derived at plan time from the
// installed helper.json (see helperDelegation) and is bound into the
// manifest: the helper main process is then required in exactly
// HelperSupervisorCgroup, otherwise in exactly its unit cgroup.
func serviceIdentities(cp AccountSpec, helperDelegated bool) map[string]ServiceIdentity {
	agent := nodeAgentExe()
	helperCgroup := "/system.slice/" + HelperUnit
	if helperDelegated {
		helperCgroup = HelperSupervisorCgroup
	}
	return map[string]ServiceIdentity{
		CPUnit:     {CPUnit, ControlPlaneExe, ControlPlaneSHA256, []string{ControlPlaneExe, "--config", CPConfig, "--terminal-relay", "--desktop-relay", "--file-stream-relay"}, cp.UID, cp.GID, "/system.slice/" + CPUnit},
		NodeUnit:   {NodeUnit, agent, runningAgentSHA256(), []string{agent, "run", "--ensure-enrolled", "--config", NodeCredentials + "/node.json"}, NodeUID, NodeGID, "/system.slice/" + NodeUnit},
		HelperUnit: {HelperUnit, agent, runningAgentSHA256(), []string{agent, "helper", "--config", HelperConfig}, 0, NodeGID, helperCgroup},
	}
}

// RevocationDecision is the reviewed record that permits teardown when typed
// node revocation was not reached. It lives in the operator stage.
type RevocationDecision struct {
	Version   int    `json:"version"`
	NodeID    string `json:"node_id"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
	DecidedBy string `json:"decided_by"`
	Reference string `json:"reference"`
}

const (
	RevocationRevoked    = "revoked"
	RevocationNotReached = "not-reached"
	DatabaseKeep         = "keep"
	DatabaseDrop         = "drop"
	decisionValue        = "teardown_without_revocation"
)

type ManifestEntry struct {
	EntrySpec
	Present   bool      `json:"present"`
	Inventory Inventory `json:"inventory,omitempty"`
}

type Manifest struct {
	Version             int                          `json:"version"`
	Scope               string                       `json:"scope"`
	Installation        string                       `json:"installation"`
	Hostname            string                       `json:"hostname"`
	VMUUID              string                       `json:"vm_uuid"`
	BootID              string                       `json:"boot_id"`
	Revocation          string                       `json:"revocation"`
	Decision            *RevocationDecision          `json:"revocation_decision,omitempty"`
	Database            string                       `json:"database"`
	Journal             JournalBinding               `json:"install_journal"`
	ReceiptSHA256       map[string]string            `json:"install_receipts_sha256"`
	Catalog             DatabaseCatalog              `json:"database_catalog"`
	ControlPlane        ControlPlaneState            `json:"control_plane"`
	CPAccount           AccountSpec                  `json:"control_plane_account"`
	RelayProjectPercent int                          `json:"relay_project_percent"`
	Services            map[string]ServiceIdentity   `json:"services"`
	HelperDelegated     bool                         `json:"helper_delegated_cgroup"`
	HelperConfigSHA256  string                       `json:"helper_config_sha256"`
	Units               map[string]UnitState         `json:"units"`
	Unrelated           map[string]UnitState         `json:"unrelated_units"`
	SSHActive           bool                         `json:"ssh_service_active"`
	Entries             []ManifestEntry              `json:"entries"`
	Preserved           map[string]Inventory         `json:"preserved"`
	Listings            map[string]map[string]Record `json:"listings"`
	RunningServices     []string                     `json:"running_services"`
	Firewall            FirewallState                `json:"firewall"`
	Accounts            []AccountState               `json:"accounts"`
	NetworkConfigSHA256 string                       `json:"network_config_sha256"`
	InstallPlanSHA256   string                       `json:"install_plan_sha256"`
	InstallSecretInputs []string                     `json:"install_secret_inputs_unhashed"`
	OrphanedOwnership   []string                     `json:"orphaned_ownership_after_account_removal"`
	// M5 is the r4 binding (absent for r2/r3 manifests).
	M5 *M5Manifest `json:"m5,omitempty"`
}

// scope is the manifest and receipt scope of the selected installation (Use).
var scope string

var hexPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

func cgroupUnder(cg, prefix string) bool { return cg == prefix || strings.HasPrefix(cg, prefix+"/") }

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// ---------- identity, units and processes ----------

func (e *Env) checkIdentity(ctx context.Context) error {
	id, err := e.Host.Identity(ctx)
	if err != nil {
		return err
	}
	if selected == nil {
		return errors.New("no installation selected")
	}
	if id.Hostname != Hostname || id.ProductUUID != VMUUID {
		return fmt.Errorf("wrong host %q uuid %q", id.Hostname, id.ProductUUID)
	}
	if err := coldBootAccepted(); err != nil {
		return err
	}
	if id.BootID != runBootID() {
		return fmt.Errorf("refusing boot %s: teardown is bound to boot %s only", id.BootID, runBootID())
	}
	return nil
}

func (e *Env) fileRecord(logical string, policy ownerPolicy) (Record, error) {
	inv, err := e.inventory(logical, policy, false)
	if err != nil {
		return Record{}, err
	}
	if inv["."].Kind != "file" {
		return Record{}, fmt.Errorf("regular file required: %s", logical)
	}
	return inv["."], nil
}

func (e *Env) pinnedFile(logical, sha string) (Record, error) {
	r, err := e.fileRecord(logical, e.rootOnly())
	if err != nil {
		return r, err
	}
	if r.SHA256 != sha || r.UID != e.RootUID || r.Mode&0o022 != 0 {
		return r, fmt.Errorf("pinned file differs: %s", logical)
	}
	return r, nil
}

func (e *Env) unitIs(ctx context.Context, name string, check func(UnitState) bool) (UnitState, error) {
	u, err := e.Host.Unit(ctx, name)
	if err != nil {
		return u, err
	}
	if !check(u) {
		b, _ := json.Marshal(u)
		return u, fmt.Errorf("unexpected %s state %s", name, b)
	}
	return u, nil
}

func loadedFrom(name string) func(UnitState) bool {
	return func(u UnitState) bool {
		return u.LoadState == "loaded" && u.FragmentPath == UnitDir+"/"+name && u.DropInPaths == ""
	}
}

func stopped(u UnitState) bool { return u.ActiveState == "inactive" && u.MainPID == 0 }

func running(u UnitState) bool { return u.ActiveState == "active" && u.SubState == "running" }

// cleanlyStopped is a unit that was stopped (or never started) and has no
// process.
func cleanlyStopped(u UnitState) bool {
	return u.ActiveState == "inactive" && u.SubState == "dead" && u.MainPID == 0
}

// revokedNodeDown is the exact form of a node unit whose agent stopped after
// its node was revoked, with no process: the agent exits ("node agent failed:
// control-plane request failed") and Restart=on-failure retries it until
// StartLimitBurst leaves the unit failed (the 19 November node after F/C).
// It may also be caught between two attempts (activating/auto-restart) or
// already stopped (inactive/dead). A stop ends a pending restart; a failed
// unit is reset after the stop (verifyServiceGone). Only the node unit, and
// only with --revocation revoked, may be in this form; any other
// active/sub-state pair or a main process refuses.
func revokedNodeDown(u UnitState) bool {
	if u.MainPID != 0 {
		return false
	}
	switch u.ActiveState + "/" + u.SubState {
	case "inactive/dead", "failed/failed", "activating/auto-restart":
		return true
	}
	return false
}

// installUnitAccepted is the plan and guard rule for a node or helper unit
// that this run has not stopped yet: running its exact identity (checked by
// liveServices), or the node, revoked, in revokedNodeDown form, or the helper
// cleanly stopped.
func installUnitAccepted(unit string, u UnitState, revoked bool) bool {
	switch unit {
	case NodeUnit:
		if m5() != nil {
			return m5NodeUnitAccepted(u, revoked)
		}
		return running(u) || (revoked && revokedNodeDown(u))
	case HelperUnit:
		return running(u) || cleanlyStopped(u)
	case CPUnit:
		return running(u)
	}
	return false
}

func notEnabled(u UnitState) bool {
	return u.UnitFileState == "disabled" || u.UnitFileState == "static"
}

// stopIsolated reports whether `systemctl stop` of this unit can only
// propagate to installation units, and nothing can start or re-activate a
// unit in response. The CP's multi-user.target enablement shows up only as
// WantedBy, which a stop does not propagate through.
func stopIsolated(u UnitState) bool {
	install := map[string]bool{}
	for _, n := range installUnits {
		install[n] = true
	}
	for _, c := range u.Coupled {
		prop, unit, _ := strings.Cut(c, ":")
		switch prop {
		case "RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "PropagatesStopTo":
			if !install[unit] {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func sameIdentity(p Process, id ServiceIdentity) bool {
	if p.Exe != id.Exe || !reflect.DeepEqual(p.Cmdline, id.Cmdline) || p.Cgroup != id.Cgroup || len(p.UIDs) != 4 || len(p.GIDs) != 4 {
		return false
	}
	for i := range p.UIDs {
		if p.UIDs[i] != id.UID || p.GIDs[i] != id.GID {
			return false
		}
	}
	return true
}

// ownedCgroups is set by Use (it names the forwarding account's slice).
var ownedCgroups []string

func ownedText() []string {
	if m5() != nil {
		out := []string{m5().Image, m5().ImageDir, m5().LoopDevice}
		out = append(out, m5LabStages()...)
		return append(append(out, InstallState, CADir, ForwardHome), m3OwnedText()...)
	}
	return m3OwnedText()
}

func m3OwnedText() []string {
	return []string{CPOpt + "/", CPEtc + "/", ConfigRoot, InputEtc, InputOpt, ReleaseRoot, "/var/lib/agents-cloud-m3", NodeState, ServiceJournal, NetworkJournal, RuntimeRoot, MountTarget, ToolDir, ForwardUser}
}

// ownedReason classifies a process as belonging to the installation. cp is
// the receipt-bound control-plane account; before it is known (zero) only
// the fixed IDs apply.
func ownedReason(p Process, ancestor bool, cp AccountSpec) string {
	owned := func(id uint32, gid bool) bool {
		if id == NodeUID || id == SmokeUID || id == ForwardUID || runtimeID(id) || (cp.UID != 0 && id == cp.UID) {
			return true
		}
		return gid && (id == ForwardGID || (cp.GID != 0 && id == cp.GID))
	}
	for _, id := range p.UIDs {
		if owned(id, false) {
			return "installation or runtime uid"
		}
	}
	for _, id := range p.GIDs {
		if owned(id, true) {
			return "installation or runtime gid"
		}
	}
	base := filepath.Base(p.Exe)
	if p.Exe != "" && (strings.HasPrefix(base, "firecracker") || strings.HasPrefix(base, "jailer")) {
		return "vmm executable"
	}
	roots := []string{ReleaseRoot, CPOpt, InputOpt, RuntimeRoot, ToolDir}
	if m5() != nil {
		roots = append(roots, m5LabStages()...)
	}
	for _, root := range roots {
		if strings.HasPrefix(p.Exe, root+"/") {
			return "installation executable"
		}
	}
	for _, cg := range ownedCgroups {
		if cgroupUnder(p.Cgroup, cg) {
			return "owned cgroup " + cg
		}
	}
	if !ancestor {
		joined := strings.Join(p.Cmdline, "\x00")
		for _, s := range ownedText() {
			if strings.Contains(joined, s) {
				return "references installation path or account"
			}
		}
	}
	return ""
}

// liveServices validates every installation service. A unit this run has
// stopped must have no main process (a failed one is reset by its stop step);
// a unit whose stop began (stopping) may have none. Any other unit must be in
// an accepted form (installUnitAccepted, which depends on whether the plan
// says the node is revoked) and, when running, run exactly its identity. It
// returns the allowed PIDs.
func (e *Env) liveServices(ctx context.Context, ids map[string]ServiceIdentity, mustBeStopped, stopping map[string]bool, revoked bool) (map[int]uint64, error) {
	allowed := map[int]uint64{}
	procs, err := e.Host.Processes()
	if err != nil {
		return nil, err
	}
	byPID := map[int]Process{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	for _, unit := range []string{CPUnit, NodeUnit, HelperUnit} {
		u, err := e.Host.Unit(ctx, unit)
		if err != nil {
			return nil, err
		}
		down := stopped(u) || (u.ActiveState == "failed" && u.MainPID == 0)
		if mustBeStopped[unit] {
			if !down {
				return nil, fmt.Errorf("%s is not stopped: %s/%s pid %d", unit, u.ActiveState, u.SubState, u.MainPID)
			}
			continue
		}
		if stopping[unit] && down {
			continue
		}
		if !installUnitAccepted(unit, u, revoked) {
			return nil, fmt.Errorf("%s is in an unaccepted state: %s/%s pid %d", unit, u.ActiveState, u.SubState, u.MainPID)
		}
		if !running(u) {
			continue
		}
		if u.MainPID <= 1 {
			return nil, fmt.Errorf("%s is not running steadily: %s pid %d", unit, u.SubState, u.MainPID)
		}
		id, known := ids[unit]
		p, ok := byPID[u.MainPID]
		if !known || !ok || !sameIdentity(p, id) {
			return nil, fmt.Errorf("%s main process %d is not the exact service identity", unit, u.MainPID)
		}
		if sha, err := e.Host.ExeSHA256(p.PID); err != nil || sha != ids[unit].ExeSHA256 {
			return nil, fmt.Errorf("%s executable hash differs", unit)
		}
		allowed[p.PID] = p.StartTicks
	}
	return allowed, nil
}

// forwardSessionHint names the known cause of a process in the forwarding
// account's session cgroup: an operator's control-plane tunnel (M-A, 22
// November: the sshd of the tunnel opened for the revoke). The refusal
// stands; the hint only says which session to close.
func forwardSessionHint(p Process) string {
	if !cgroupUnder(p.Cgroup, fmt.Sprintf("/user.slice/user-%d.slice", ForwardUID)) {
		return ""
	}
	return fmt.Sprintf(" (a session of the forwarding account %s: an operator's control-plane tunnel is still open; close it and see 0 established SSH sessions before plan or apply)", ForwardUser)
}

// processGuard refuses every installation-related process other than the
// exact main processes of the still-running installation services.
func (e *Env) processGuard(allowed map[int]uint64) error {
	procs, err := e.Host.Processes()
	if err != nil {
		return err
	}
	byPID := map[int]Process{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	self := e.Host.Self()
	ancestors := map[int]bool{}
	for pid, n := byPID[self].PPID, 0; pid > 1 && n < 4096; n++ {
		ancestors[pid] = true
		pid = byPID[pid].PPID
	}
	for _, p := range procs {
		if p.PID == self {
			continue
		}
		if ticks, ok := allowed[p.PID]; ok && ticks == p.StartTicks {
			continue
		}
		if r := ownedReason(p, ancestors[p.PID], e.cpAccount()); r != "" {
			return fmt.Errorf("refusing owned or unexpected process %d (%s): %s%s", p.PID, filepath.Base(p.Exe), r, forwardSessionHint(p))
		}
	}
	return nil
}

// rootProtected requires logical and every ancestor to be a root-owned
// directory that no other user can write.
func (e *Env) rootProtected(logical string) error {
	for p := logical; ; p = filepath.Dir(p) {
		r, err := e.inventoryRoot(p)
		if err != nil {
			return err
		}
		if r.Kind != "dir" || r.UID != e.RootUID || r.Mode&0o022 != 0 {
			return fmt.Errorf("archive path ancestor is not root-protected: %s", p)
		}
		if p == "/" {
			return nil
		}
	}
}

// checkPlacement proves one move can be a same-mount rename before anything
// is moved.
func (e *Env) checkPlacement(s EntrySpec) error {
	anchor := filepath.Dir(s.Target)
	holder := filepath.Dir(anchor)
	if err := e.rootProtected(filepath.Dir(s.Source)); err != nil {
		return err
	}
	if err := e.rootProtected(holder); err != nil {
		return err
	}
	if e.MountID == nil {
		return errors.New("mount identity unavailable")
	}
	src, err := e.inventoryRoot(s.Source)
	if err != nil {
		return err
	}
	srcMnt, err := e.MountID(e.path(s.Source))
	if err != nil {
		return err
	}
	places := []string{holder}
	if ok, err := exists(e.path(anchor)); err != nil {
		return err
	} else if ok {
		places = append(places, anchor)
	}
	for _, p := range places {
		r, err := e.inventoryRoot(p)
		if err != nil {
			return err
		}
		mnt, err := e.MountID(e.path(p))
		if err != nil {
			return err
		}
		if r.Device != src.Device || mnt != srcMnt {
			return fmt.Errorf("refusing cross-mount archive of %s to %s", s.Source, p)
		}
	}
	return nil
}

// ---------- guards ----------

var unitShadowDirs = []string{"/run/systemd/system", "/run/systemd/transient", "/etc/systemd/system.control", "/run/systemd/system.control", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system"}

// unitLinks finds every link naming or targeting an installation unit, and
// refuses drop-ins or shadow fragments that could survive archival.
func (e *Env) unitLinks() ([]string, error) {
	units := map[string]bool{}
	for _, u := range installUnits {
		units[u] = true
	}
	for u := range units {
		if ok, err := exists(e.path(UnitDir + "/" + u + ".d")); err != nil || ok {
			return nil, fmt.Errorf("refusing unit drop-in for %s", u)
		}
		for _, d := range unitShadowDirs {
			for _, n := range []string{u, u + ".d"} {
				if ok, err := exists(e.path(d + "/" + n)); err != nil || ok {
					return nil, fmt.Errorf("refusing shadow unit path %s/%s", d, n)
				}
			}
		}
	}
	var links []string
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		names, err := readNames(e.path(dir))
		if err != nil {
			return err
		}
		for _, n := range names {
			p := dir + "/" + n
			s, err := os.Lstat(e.path(p))
			if err != nil {
				return err
			}
			if s.Mode()&os.ModeSymlink != 0 {
				t, err := os.Readlink(e.path(p))
				if err != nil {
					return err
				}
				if units[n] || units[filepath.Base(t)] {
					links = append(links, p)
				}
			} else if s.IsDir() && depth < 3 {
				if err = walk(p, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(UnitDir, 0); err != nil {
		return nil, err
	}
	sort.Strings(links)
	return links, nil
}

func (e *Env) checkLinks(m *Manifest) error {
	links, err := e.unitLinks()
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, en := range m.Entries {
		if en.Link && en.Present {
			allowed[en.Source] = true
		}
	}
	for _, l := range links {
		if !allowed[l] {
			return fmt.Errorf("refusing unexpected unit enablement or alias link %s", l)
		}
	}
	return nil
}

func volatileNames(dir string) map[string]bool {
	out := map[string]bool{}
	for _, s := range Allowlist() {
		if filepath.Dir(s.Source) == dir {
			out[filepath.Base(s.Source)] = true
		}
	}
	for _, a := range Anchors {
		if filepath.Dir(a) == dir {
			out[filepath.Base(a)] = true
			out[filepath.Base(a)+anchorCreating] = true
		}
	}
	if m5() != nil && dir == DataRoot {
		out[filepath.Base(m5().ImageDir)] = true
		out[filepath.Base(labMount())] = true
	}
	return out
}

func (e *Env) checkListings(m *Manifest) error {
	for dir, before := range m.Listings {
		now, err := e.listing(dir)
		if err != nil {
			return err
		}
		vol := volatileNames(dir)
		for n, r := range before {
			if !vol[n] && now[n] != r {
				return fmt.Errorf("unrelated path changed or removed: %s/%s", dir, n)
			}
		}
		for n := range now {
			if _, ok := before[n]; !ok && !vol[n] {
				return fmt.Errorf("unexpected new path: %s/%s", dir, n)
			}
		}
	}
	return nil
}

func (e *Env) checkPreserved(m *Manifest) error {
	for p, inv := range m.Preserved {
		now, err := e.inventory(p, anyOwner(), false)
		if err != nil {
			return fmt.Errorf("preserved record unavailable %s: %w", p, err)
		}
		if !reflect.DeepEqual(now, inv) {
			return fmt.Errorf("preserved record changed: %s", p)
		}
	}
	return nil
}

func (e *Env) checkMounts() error {
	mounts, err := e.Host.Mounts()
	if err != nil {
		return err
	}
	for _, mnt := range mounts {
		for _, s := range Allowlist() {
			if under(mnt, s.Source) || under(mnt, s.Target) {
				return fmt.Errorf("refusing mount at %s", mnt)
			}
		}
		for _, a := range append(append([]string(nil), Anchors...), Stage) {
			if under(mnt, a) {
				return fmt.Errorf("refusing mount at %s", mnt)
			}
		}
	}
	return nil
}

func (e *Env) checkNetworkAbsence(ctx context.Context) error {
	ns, err := e.Host.Netns()
	if err != nil {
		return err
	}
	for _, n := range ns {
		if strings.HasPrefix(n, "ac") {
			return fmt.Errorf("managed network namespace %s remains", n)
		}
	}
	fw, err := e.Host.Firewall(ctx)
	if err != nil {
		return err
	}
	if fw != (FirewallState{}) {
		return fmt.Errorf("firewall rules present: %+v", fw)
	}
	return nil
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// checkUnrelated requires the unrelated object store and PostgreSQL to keep
// their exact state and main process.
func (e *Env) checkUnrelated(ctx context.Context, m *Manifest) error {
	for name, want := range m.Unrelated {
		if _, err := e.unitIs(ctx, name, func(u UnitState) bool {
			return u.LoadState == want.LoadState && u.ActiveState == want.ActiveState && u.MainPID == want.MainPID
		}); err != nil {
			return fmt.Errorf("unrelated unit changed: %w", err)
		}
	}
	return nil
}

// guard is re-run before every mutating step. mustBeStopped names the units
// this run has already stopped, stopping those whose stop it has begun.
func (e *Env) guard(ctx context.Context, m *Manifest, mustBeStopped, stopping map[string]bool, forwarding json.RawMessage) error {
	if err := e.checkIdentity(ctx); err != nil {
		return err
	}
	if m.BootID != runBootID() {
		return errors.New("manifest boot differs")
	}
	if err := e.checkPreserved(m); err != nil {
		return err
	}
	if err := e.checkListings(m); err != nil {
		return err
	}
	if err := e.checkUnrelated(ctx, m); err != nil {
		return err
	}
	allowed, err := e.liveServices(ctx, m.Services, mustBeStopped, stopping, m.Revocation == RevocationRevoked)
	if err != nil {
		return err
	}
	// The w3pp-e4 live VMM, until r4's helper stop (m5_abandon_live.go).
	live, err := e.liveVMMGuard(m, mustBeStopped, stopping, allowed)
	if err != nil {
		return err
	}
	if err := e.processGuard(allowed); err != nil {
		return err
	}
	if err := e.checkMounts(); err != nil {
		return err
	}
	if err := e.checkNetworkAbsenceFor(ctx, live); err != nil {
		return err
	}
	if forwarding != nil {
		now, err := e.Host.ObserveForwarding(ctx)
		if err != nil {
			return err
		}
		if !sameJSON(now, forwarding) {
			return errors.New("forwarding state drifted from the recorded rollback")
		}
	}
	return nil
}

// ---------- state directory ----------

func (e *Env) prepareState() error {
	if err := e.noSymlinkAncestors(StateDir); err != nil {
		return err
	}
	parent, err := e.inventoryRoot(Stage)
	if err != nil {
		return err
	}
	if parent.Kind != "dir" || parent.UID != e.RootUID || parent.Mode&0o077 != 0 {
		return errors.New("teardown stage must be a root-owned 0700 directory")
	}
	if ok, err := exists(e.path(StateDir)); err != nil {
		return err
	} else if !ok {
		if err = os.Mkdir(e.path(StateDir), 0o700); err != nil {
			return err
		}
		if err = os.Chmod(e.path(StateDir), 0o700); err != nil {
			return err
		}
		if err = syncDir(e.path(Stage)); err != nil {
			return err
		}
	}
	r, err := e.inventoryRoot(StateDir)
	if err != nil {
		return err
	}
	if r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 {
		return errors.New("teardown state directory must be root-owned 0700")
	}
	return nil
}

func (e *Env) inventoryRoot(logical string) (Record, error) {
	if err := e.noSymlinkAncestors(logical); err != nil {
		return Record{}, err
	}
	r, _, err := e.stat(logical)
	return r, err
}

func (e *Env) lock() (*os.File, error) {
	p := e.path(StateDir + "/" + lockName)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|noFollowFlag, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	id, idErr := identity(st)
	if err != nil || idErr != nil || !st.Mode().IsRegular() || id.nlink != 1 || id.uid != e.RootUID || st.Mode().Perm() != 0o600 {
		f.Close()
		return nil, errors.New("unsafe teardown lock")
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, errors.New("another teardown run holds the lock")
	}
	return f, nil
}

// WriteJSON prints one compact JSON line.
func WriteJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}
