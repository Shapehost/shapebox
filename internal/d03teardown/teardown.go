package d03teardown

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

// Env binds the teardown to a filesystem root and host adapter. Production is
// Root "/" with root ownership; tests use a temporary root and a fake host.
type Env struct {
	Root    string
	RootUID uint32
	RootGID uint32
	Host    Host
	Rename  func(source, target string) error
	// MountID returns the mount identity (statx STATX_MNT_ID) of a path
	// without following a final symlink. A nil MountID refuses every move.
	MountID func(path string) (uint64, error)
	// Fault simulates interruption at named points in tests; nil in production.
	Fault func(point string) error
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
func (e *Env) installPolicy(runtime bool) ownerPolicy {
	return ownerPolicy{uids: map[uint32]bool{e.RootUID: true, ServiceUID: true}, gids: map[uint32]bool{e.RootGID: true, ServiceGID: true}, runtime: runtime}
}

// entryPolicy: unit files and links are root-only; the managed run may also
// hold runtime-range owners; everything else is root or the service account.
func (e *Env) entryPolicy(s EntrySpec) ownerPolicy {
	if s.Link || strings.HasPrefix(s.Source, UnitDir+"/") {
		return e.rootOnly()
	}
	return e.installPolicy(s.Runtime)
}
func anyOwner() ownerPolicy { return ownerPolicy{any: true} }
func (e *Env) fault(point string) error {
	if e.Fault != nil {
		return e.Fault(point)
	}
	return nil
}

type HelperIdentity struct {
	PID        int      `json:"pid"`
	StartTicks uint64   `json:"start_ticks"`
	Exe        string   `json:"exe"`
	ExeSHA256  string   `json:"exe_sha256"`
	Cmdline    []string `json:"cmdline"`
	Cgroup     string   `json:"cgroup"`
	UnitSHA256 string   `json:"unit_sha256"`
}

func expectedHelper() HelperIdentity {
	return HelperIdentity{HelperPID, HelperStartTicks, HelperExe, HelperExeSHA256, []string{HelperExe, "helper-recovery", "--config", HelperConfig}, HelperCgroup, RecoveryHelperUnitSHA256}
}

type ManifestEntry struct {
	EntrySpec
	Present   bool      `json:"present"`
	Inventory Inventory `json:"inventory,omitempty"`
}

type Manifest struct {
	Version             int                          `json:"version"`
	Scope               string                       `json:"scope"`
	RunID               string                       `json:"run_id"`
	WitnessRunID        string                       `json:"witness_run_id"`
	Hostname            string                       `json:"hostname"`
	VMUUID              string                       `json:"vm_uuid"`
	BootID              string                       `json:"boot_id"`
	Helper              HelperIdentity               `json:"helper"`
	Entries             []ManifestEntry              `json:"entries"`
	Preserved           map[string]Inventory         `json:"preserved"`
	Listings            map[string]map[string]Record `json:"listings"`
	ObjectStore         UnitState                    `json:"object_store"`
	RunningServices     []string                     `json:"running_services"`
	Firewall            FirewallState                `json:"firewall"`
	Account             AccountState                 `json:"account"`
	NetworkConfigSHA256 string                       `json:"network_config_sha256"`
	InstallPlanSHA256   string                       `json:"install_plan_sha256"`
	InstallFileDrift    []string                     `json:"install_file_drift"`
	InstallSecretInputs []string                     `json:"install_secret_inputs_unhashed"`
	OrphanedOwnership   []string                     `json:"orphaned_ownership_after_account_removal"`
}

const scope = "archive the d03d installation only; retain schema, backup dump, failed report, typed receipts and recovery stage"

var hexPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

func cgroupUnder(cg, prefix string) bool { return cg == prefix || strings.HasPrefix(cg, prefix+"/") }

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// ---------- identity, units and processes ----------

func (e *Env) checkIdentity(ctx context.Context) error {
	id, err := e.Host.Identity(ctx)
	if err != nil {
		return err
	}
	if id.Hostname != Hostname || id.ProductUUID != VMUUID {
		return fmt.Errorf("wrong host %q uuid %q", id.Hostname, id.ProductUUID)
	}
	if id.BootID != BootID {
		return fmt.Errorf("refusing boot %s: teardown is bound to boot %s only", id.BootID, BootID)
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

func (e *Env) pinned(logical, sha string) (Record, error) {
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

// stopIsolated reports whether `systemctl stop` of this unit can only
// propagate to the installation units, and nothing can start or re-activate
// a unit in response (OnSuccess=, OnFailure=, Upholds=, triggers).
func stopIsolated(u UnitState) bool {
	install := map[string]bool{NodeUnit: true, HelperUnit: true, NetworkUnit: true}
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

func isExactHelper(p Process) bool {
	want := expectedHelper()
	return p.PID == want.PID && p.StartTicks == want.StartTicks && p.Exe == want.Exe && reflect.DeepEqual(p.Cmdline, want.Cmdline) && p.Cgroup == want.Cgroup
}

var ownedCgroups = []string{"/system.slice/" + HelperUnit, "/system.slice/" + NodeUnit, "/system.slice/" + NetworkUnit, "/system.slice/" + RecoveryCPUnit, "/agents-cloud-m0", "/agents-cloud-helper-smoke", "/agents-cloud-helper-persistent"}
var ownedText = []string{ReleaseRoot + "/", ConfigRoot, NodeState, InstallJournal, NetworkJournal, MountTarget, ManagedRun, WorkDir, RunID}

func ownedReason(p Process, ancestor bool) string {
	runtimeID := func(id uint32) bool { return id >= RuntimeUIDBase && id < RuntimeUIDBase+RuntimeUIDCount }
	for _, id := range p.UIDs {
		if id == ServiceUID || runtimeID(id) {
			return "service or runtime uid"
		}
	}
	for _, id := range p.GIDs {
		if id == ServiceGID || runtimeID(id) {
			return "service or runtime gid"
		}
	}
	base := filepath.Base(p.Exe)
	if p.Exe != "" && (strings.HasPrefix(base, "firecracker") || strings.HasPrefix(base, "jailer")) {
		return "vmm executable"
	}
	if strings.HasPrefix(p.Exe, ReleaseRoot+"/") || strings.HasPrefix(p.Exe, Stage+"/bin/") {
		return "installation or recovery executable"
	}
	for _, cg := range ownedCgroups {
		if cgroupUnder(p.Cgroup, cg) {
			return "owned cgroup " + cg
		}
	}
	if !ancestor {
		joined := strings.Join(p.Cmdline, "\x00")
		for _, s := range ownedText {
			if strings.Contains(joined, s) {
				return "references installation path"
			}
		}
	}
	return ""
}

// processGuard refuses every owned or installation-related process other than
// the exact recovery helper while it is still allowed to run.
func (e *Env) processGuard(allowHelper bool) error {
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
	descends := func(p Process) bool {
		for pid, n := p.PPID, 0; pid > 1 && n < 4096; n++ {
			if pid == HelperPID {
				return true
			}
			pid = byPID[pid].PPID
		}
		return false
	}
	for _, p := range procs {
		if p.PID == self {
			continue
		}
		if allowHelper && isExactHelper(p) {
			continue
		}
		if allowHelper && p.PID == HelperPID && !isExactHelper(p) {
			return errors.New("process 19789 is not the exact recovery helper identity")
		}
		if !allowHelper && p.PID == HelperPID && p.StartTicks == HelperStartTicks {
			return errors.New("recovery helper 19789 remains")
		}
		if allowHelper && (cgroupUnder(p.Cgroup, HelperCgroup) || descends(p)) {
			return fmt.Errorf("recovery helper descendant or cgroup member %d remains", p.PID)
		}
		if r := ownedReason(p, ancestors[p.PID]); r != "" {
			return fmt.Errorf("refusing owned or unrelated process %d (%s): %s", p.PID, filepath.Base(p.Exe), r)
		}
		if p.Exe == ControlPlaneExe || p.Exe == HelperExe || p.Exe == VMCTL {
			return fmt.Errorf("recovery executable process %d remains", p.PID)
		}
	}
	return nil
}

func (e *Env) checkHelperRunning(ctx context.Context) (HelperIdentity, error) {
	want := expectedHelper()
	if _, err := e.unitIs(ctx, HelperUnit, func(u UnitState) bool {
		return loadedFrom(HelperUnit)(u) && u.ActiveState == "active" && u.SubState == "running" && u.MainPID == HelperPID && u.Restart == "no" && stopIsolated(u)
	}); err != nil {
		return want, err
	}
	if _, err := e.pinned(UnitDir+"/"+HelperUnit, RecoveryHelperUnitSHA256); err != nil {
		return want, err
	}
	procs, err := e.Host.Processes()
	if err != nil {
		return want, err
	}
	found := false
	for _, p := range procs {
		if p.PID != HelperPID {
			continue
		}
		found = true
		if !isExactHelper(p) {
			return want, errors.New("process 19789 is not the exact recovery helper identity")
		}
		for _, id := range p.UIDs {
			if id != 0 {
				return want, errors.New("recovery helper uid differs")
			}
		}
		for _, id := range p.GIDs {
			if id != ServiceGID {
				return want, errors.New("recovery helper gid differs")
			}
		}
	}
	if !found {
		return want, errors.New("recovery helper 19789 not running")
	}
	if sha, err := e.Host.ExeSHA256(HelperPID); err != nil || sha != HelperExeSHA256 {
		return want, errors.New("recovery helper executable hash differs")
	}
	return want, e.processGuard(true)
}

func (e *Env) verifyHelperGone(ctx context.Context) error {
	u, err := e.Host.Unit(ctx, HelperUnit)
	if err != nil {
		return err
	}
	if u.ActiveState == "failed" && u.MainPID == 0 && u.LoadState == "loaded" {
		if err = e.Host.Systemctl(ctx, "reset-failed", HelperUnit); err != nil {
			return err
		}
		if u, err = e.Host.Unit(ctx, HelperUnit); err != nil {
			return err
		}
	}
	if !stopped(u) || (u.LoadState != "loaded" && u.LoadState != "not-found") {
		return fmt.Errorf("recovery helper unit not stopped: %s/%s pid %d", u.ActiveState, u.SubState, u.MainPID)
	}
	procs, err := e.Host.Processes()
	if err != nil {
		return err
	}
	for _, p := range procs {
		if (p.PID == HelperPID && p.StartTicks == HelperStartTicks) || cgroupUnder(p.Cgroup, HelperCgroup) || p.Exe == HelperExe {
			return fmt.Errorf("recovery helper or descendant %d remains", p.PID)
		}
	}
	if _, residue, err := e.Host.CgroupResidue(HelperCgroup); err != nil || residue {
		return errors.New("recovery helper cgroup residue remains")
	}
	if ok, err := exists(e.path(HelperRuntimeDir)); err != nil || ok {
		return errors.New("recovery helper runtime directory remains")
	}
	return nil
}

// rootProtected requires logical and every ancestor to be a root-owned
// directory that no other user can write, so only root can redirect a
// path-based rename beneath it between verification and the move.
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
// is moved: the source and the directory that holds (or will hold) its anchor
// share one device and one mount, and both parent chains are root-protected.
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
	units := map[string]bool{NodeUnit: true, HelperUnit: true, NetworkUnit: true}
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
			out[filepath.Base(a)+anchorCreatingFx] = true
		}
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
		for _, a := range Anchors {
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

// guard is re-run before every mutating step.
func (e *Env) guard(ctx context.Context, m *Manifest, allowHelper bool, forwarding json.RawMessage) error {
	if err := e.checkIdentity(ctx); err != nil {
		return err
	}
	if m.BootID != BootID {
		return errors.New("manifest boot differs")
	}
	if err := e.checkPreserved(m); err != nil {
		return err
	}
	if err := e.checkListings(m); err != nil {
		return err
	}
	if _, err := e.unitIs(ctx, RecoveryCPUnit, func(u UnitState) bool { return u.LoadState == "not-found" && stopped(u) }); err != nil {
		return err
	}
	if m.ObjectStore.LoadState == "loaded" {
		if _, err := e.unitIs(ctx, ObjectStoreUnit, func(u UnitState) bool {
			return u.ActiveState == m.ObjectStore.ActiveState && u.MainPID == m.ObjectStore.MainPID
		}); err != nil {
			return fmt.Errorf("unrelated object store changed: %w", err)
		}
	}
	if err := e.processGuard(allowHelper); err != nil {
		return err
	}
	if err := e.checkMounts(); err != nil {
		return err
	}
	if err := e.checkNetworkAbsence(ctx); err != nil {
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

// ---------- plan ----------

func (e *Env) prepareState() error {
	if err := e.noSymlinkAncestors(StateDir); err != nil {
		return err
	}
	parent, err := e.inventoryRoot(filepath.Dir(StateDir))
	if err != nil {
		return err
	}
	if parent.Kind != "dir" || parent.UID != e.RootUID || parent.Mode&0o077 != 0 {
		return errors.New("recovery private directory must be root-owned 0700")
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
		if err = syncDir(e.path(filepath.Dir(StateDir))); err != nil {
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

type installCompletion struct {
	PlanDigest string `json:"plan_sha256"`
	Files      []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	State       struct{ Path string } `json:"state"`
	MountTarget struct{ Path string } `json:"mount_target"`
}

func (e *Env) readLenient(logical string, out any) (Record, error) {
	r, err := e.fileRecord(logical, e.rootOnly())
	if err != nil {
		return r, err
	}
	if r.Mode != 0o600 || r.Size > maxPrivateJSON {
		return r, fmt.Errorf("unprotected installation record %s", logical)
	}
	b, err := os.ReadFile(e.path(logical))
	if err != nil {
		return r, err
	}
	if digest(b) != r.SHA256 {
		return r, fmt.Errorf("installation record changed while reading %s", logical)
	}
	return r, json.Unmarshal(b, out)
}

func (e *Env) installBinding(m *Manifest) error {
	var net struct {
		Version    int    `json:"version"`
		DataDir    string `json:"data_dir"`
		PlanDigest string `json:"plan_sha256"`
	}
	r, err := e.readLenient(NetworkConfig, &net)
	if err != nil {
		return err
	}
	if net.Version != 1 || net.DataDir != DataRoot || !hexPin.MatchString(net.PlanDigest) {
		return errors.New("network configuration is not bound to this installation")
	}
	m.NetworkConfigSHA256 = r.SHA256
	var done installCompletion
	if _, err = e.readLenient(InstallJournal+"/complete.json", &done); err != nil {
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
	for _, f := range done.Files {
		inScope := false
		for _, en := range m.Entries {
			if !en.Link && under(f.Path, en.Source) {
				inScope = true
			}
		}
		if !inScope {
			return fmt.Errorf("installed file outside teardown allowlist: %s", f.Path)
		}
		if f.Path == ReleaseRoot+"/releases/"+ReleaseSHA256+"/node-agent" && f.SHA256 != ReleaseSHA256 {
			return errors.New("installed release pin differs")
		}
		if unhashedSecretInputs[f.Path] {
			// The installer records these secret inputs without a hash on
			// purpose (serviceinstall replay requires the hash to be empty).
			if f.SHA256 != "" {
				return fmt.Errorf("secret input unexpectedly hashed in install journal: %s", f.Path)
			}
			if cur, ok := current[f.Path]; !ok || cur.Kind != "file" {
				return fmt.Errorf("secret input missing from installation: %s", f.Path)
			}
			m.InstallSecretInputs = append(m.InstallSecretInputs, f.Path)
			continue
		}
		if !hexPin.MatchString(f.SHA256) {
			return fmt.Errorf("installed file has no recorded sha256: %s", f.Path)
		}
		if cur, ok := current[f.Path]; !ok || cur.Kind != "file" || cur.SHA256 != f.SHA256 {
			m.InstallFileDrift = append(m.InstallFileDrift, f.Path)
		}
	}
	sort.Strings(m.InstallFileDrift)
	sort.Strings(m.InstallSecretInputs)
	return nil
}

// unhashedSecretInputs mirrors serviceinstall replay: these installed files
// are secret inputs whose journal entries deliberately carry no sha256.
var unhashedSecretInputs = map[string]bool{
	ConfigRoot + "/ticket":                       true,
	ConfigRoot + "/publication-credentials.json": true,
}

// Plan verifies the exact current state and writes the private manifest. It
// performs no service, network, account or archive action.
func (e *Env) Plan(ctx context.Context, bootID string) (string, *Manifest, error) {
	if bootID != BootID {
		return "", nil, fmt.Errorf("plan is bound to boot %s", BootID)
	}
	if err := e.prepareState(); err != nil {
		return "", nil, err
	}
	l, err := e.lock()
	if err != nil {
		return "", nil, err
	}
	defer l.Close()
	if ok, err := exists(e.path(StateDir + "/" + manifestName)); err != nil || ok {
		return "", nil, errors.New("teardown manifest already exists; this is a one-run tool")
	}
	if ok, err := exists(e.path(StateDir + "/" + stepsDirName)); err != nil || ok {
		return "", nil, errors.New("teardown journal already exists")
	}
	if err = e.checkIdentity(ctx); err != nil {
		return "", nil, err
	}
	m := &Manifest{Version: ManifestVersion, Scope: scope, RunID: RunID, WitnessRunID: WitnessRunID, Hostname: Hostname, VMUUID: VMUUID, BootID: BootID, Preserved: map[string]Inventory{}, Listings: map[string]map[string]Record{}}
	if m.Helper, err = e.checkHelperRunning(ctx); err != nil {
		return "", nil, err
	}
	if _, err = e.unitIs(ctx, NodeUnit, func(u UnitState) bool { return loadedFrom(NodeUnit)(u) && stopped(u) }); err != nil {
		return "", nil, err
	}
	if _, err = e.unitIs(ctx, NetworkUnit, func(u UnitState) bool {
		return loadedFrom(NetworkUnit)(u) && u.ExecStop == "" && u.MainPID == 0 && u.ActiveState == "active" && u.SubState == "exited" && stopIsolated(u)
	}); err != nil {
		return "", nil, err
	}
	if _, err = e.unitIs(ctx, RecoveryCPUnit, func(u UnitState) bool { return u.LoadState == "not-found" && stopped(u) }); err != nil {
		return "", nil, err
	}
	for path, sha := range map[string]string{UnitDir + "/" + NodeUnit: NodeUnitSHA256, UnitDir + "/" + NetworkUnit: NetworkUnitSHA256} {
		if _, err = e.pinned(path, sha); err != nil {
			return "", nil, err
		}
	}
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
			if s.Link && en.Inventory["."].Target != UnitDir+"/"+filepath.Base(s.Source) {
				return "", nil, fmt.Errorf("foreign enablement link target at %s", s.Source)
			}
			if err = e.checkPlacement(s); err != nil {
				return "", nil, err
			}
		}
		for _, p := range []string{s.Target, filepath.Dir(s.Target), filepath.Dir(s.Target) + anchorCreatingFx} {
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
		if en.Source == NodeState {
			for _, t := range RecoveryTickets {
				if r, ok := en.Inventory[t]; !ok || r.Kind != "file" {
					return "", nil, fmt.Errorf("consumed recovery ticket missing from node state: %s", t)
				}
			}
		}
		if en.Source == NetworkJournal {
			want := map[string]bool{".": true, BootID: true, BootID + "/intent.json": true, BootID + "/complete.json": true}
			for k := range en.Inventory {
				if !want[k] {
					return "", nil, fmt.Errorf("unexpected network journal path: %s", k)
				}
			}
			if len(en.Inventory) != len(want) {
				return "", nil, errors.New("network journal is not the prepared same-boot journal")
			}
		}
	}
	if err = e.installBinding(m); err != nil {
		return "", nil, err
	}
	for _, p := range preservedTrees {
		if m.Preserved[p], err = e.inventory(p, anyOwner(), false); err != nil {
			return "", nil, err
		}
	}
	for _, p := range preservedTrees {
		for rel, r := range m.Preserved[p] {
			if r.UID == ServiceUID || r.GID == ServiceGID {
				m.OrphanedOwnership = append(m.OrphanedOwnership, filepath.Join(p, rel))
			}
		}
	}
	for p, sha := range pinnedFiles() {
		r, err := e.pinned(p, sha)
		if err != nil {
			return "", nil, err
		}
		m.Preserved[p] = Inventory{".": r}
	}
	if m.Preserved[ReportDir]["result.json"].SHA256 != FailedReportSHA256 || m.Preserved[BackupRoot]["attempt-2/schema.dump"].SHA256 != BackupDumpSHA256 {
		return "", nil, errors.New("failed report or verified backup dump differs from its pin")
	}
	for _, d := range preservedListings {
		if m.Listings[d], err = e.listing(d); err != nil {
			return "", nil, err
		}
		vol := volatileNames(d)
		names := make([]string, 0, len(m.Listings[d]))
		for n := range m.Listings[d] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			r := m.Listings[d][n]
			if !vol[n] && (r.UID == ServiceUID || r.GID == ServiceGID) {
				m.OrphanedOwnership = append(m.OrphanedOwnership, d+"/"+n)
			}
		}
		if r, err := e.inventoryRoot(d); err == nil && (r.UID == ServiceUID || r.GID == ServiceGID) {
			m.OrphanedOwnership = append(m.OrphanedOwnership, d)
		}
	}
	sort.Strings(m.OrphanedOwnership)
	if m.Account, err = e.Host.Account(ctx); err != nil {
		return "", nil, err
	}
	if !reflect.DeepEqual(m.Account, expectedAccount()) {
		return "", nil, errors.New("service account differs from the exact agents-cloud 61002 nologin account")
	}
	if ok, err := exists(e.path(ServiceHome)); err != nil || ok {
		return "", nil, errors.New("service account home must not exist")
	}
	if m.RunningServices, err = e.Host.RunningServices(ctx); err != nil {
		return "", nil, err
	}
	if m.ObjectStore, err = e.Host.Unit(ctx, ObjectStoreUnit); err != nil {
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

// ---------- manifest and journal ----------

func (e *Env) loadManifest(sha string) (*Manifest, error) {
	if !hexPin.MatchString(sha) {
		return nil, errors.New("exact manifest sha256 required")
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
	if m.Version != ManifestVersion || m.Scope != scope || m.RunID != RunID || m.WitnessRunID != WitnessRunID || m.Hostname != Hostname || m.VMUUID != VMUUID || m.BootID != BootID {
		return nil, errors.New("manifest is not bound to this teardown")
	}
	if !reflect.DeepEqual(m.Helper, expectedHelper()) || !reflect.DeepEqual(m.Account, expectedAccount()) {
		return nil, errors.New("manifest helper or account binding differs")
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
	want := map[string]bool{}
	for _, p := range preservedTrees {
		want[p] = true
	}
	for p := range pinnedFiles() {
		want[p] = true
	}
	if len(m.Preserved) != len(want) {
		return nil, errors.New("manifest preserved set differs")
	}
	for p, inv := range m.Preserved {
		if !want[p] || len(inv) == 0 {
			return nil, errors.New("manifest preserved set differs")
		}
	}
	if len(m.Listings) != len(preservedListings) {
		return nil, errors.New("manifest listing set differs")
	}
	for _, d := range preservedListings {
		if _, ok := m.Listings[d]; !ok {
			return nil, errors.New("manifest listing set differs")
		}
	}
	return &m, nil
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

// ---------- apply ----------

type ArchivedEntry struct {
	Source          string `json:"source"`
	Target          string `json:"target"`
	Present         bool   `json:"present"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
}

type Receipt struct {
	Version                  int             `json:"version"`
	Scope                    string          `json:"scope"`
	RunID                    string          `json:"run_id"`
	WitnessRunID             string          `json:"witness_run_id"`
	VMUUID                   string          `json:"vm_uuid"`
	BootID                   string          `json:"boot_id"`
	ManifestSHA256           string          `json:"manifest_sha256"`
	HelperStopped            HelperIdentity  `json:"helper_stopped"`
	HelperUnitRestoredSHA256 string          `json:"helper_unit_restored_sha256"`
	ForwardingSnapshot       json.RawMessage `json:"forwarding_snapshot"`
	NetworkUnitStopped       bool            `json:"network_unit_stopped"`
	Archived                 []ArchivedEntry `json:"archived"`
	Anchors                  []string        `json:"anchors"`
	ServicesAbsent           bool            `json:"services_absent"`
	InstallPathsAbsent       bool            `json:"install_paths_absent"`
	AccountAbsent            bool            `json:"account_absent"`
	ForwardingRemoved        bool            `json:"forwarding_removed"`
	SchemaActions            string          `json:"schema_actions"`
	RetainedSchema           string          `json:"retained_schema"`
	RetainedBackupSHA256     string          `json:"retained_backup_sha256"`
	FailedReportSHA256       string          `json:"failed_report_sha256"`
	TypedReceiptsSHA256      string          `json:"typed_receipts_sha256"`
	RunningServicesAdded     []string        `json:"unrelated_running_services_added"`
	OriginalRunPassed        bool            `json:"original_run_passed"`
	RuntimeAcceptance        bool            `json:"runtime_acceptance"`
	IndependentObservation   string          `json:"independent_observation"`
	// RunningServicesIdleExited are the plan-time services the teardown
	// never acted on that had exited by themselves cleanly by finish
	// (idleexit.Verdict). Omitted when empty, so such a receipt is
	// byte-identical to one written before the field existed.
	RunningServicesIdleExited []string `json:"unrelated_running_services_idle_exited,omitempty"`
}

// Apply runs every journaled step. It is safe to re-run after interruption:
// completed steps are re-verified, and a step with an intent but no completion
// only continues from a recognized state.
func (e *Env) Apply(ctx context.Context, sha string) (*Receipt, error) {
	if err := e.prepareState(); err != nil {
		return nil, err
	}
	l, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	m, err := e.loadManifest(sha)
	if err != nil {
		return nil, err
	}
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
	if err = e.stepHelperStop(ctx, m, sha); err != nil {
		return nil, fmt.Errorf("helper-stop: %w", err)
	}
	restored, err := e.stepHelperRestore(ctx, m, sha)
	if err != nil {
		return nil, fmt.Errorf("helper-unit-restore: %w", err)
	}
	fwd, err := e.stepForwarding(ctx, m, sha)
	if err != nil {
		return nil, fmt.Errorf("forwarding-rollback: %w", err)
	}
	if err = e.stepNetworkStop(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("network-unit-stop: %w", err)
	}
	archived, err := e.stepArchive(ctx, m, sha, restored, fwd)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	if err = e.stepUnitsUnloaded(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("units-unloaded: %w", err)
	}
	if err = e.stepAccount(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, fmt.Errorf("account-remove: %w", err)
	}
	return e.finish(ctx, m, sha, restored, fwd, archived)
}

const (
	stepHelperStop    = "01-helper-stop"
	stepHelperRestore = "02-helper-unit-restore"
	stepForwarding    = "03-forwarding-rollback"
	stepNetworkStop   = "04-network-unit-stop"
	stepAnchors       = "05-anchors"
	stepUnitsUnloaded = "07-units-unloaded"
	stepAccount       = "08-account-remove"
)

func archiveStep(i int) string { return fmt.Sprintf("06-archive-%02d", i) }

func (e *Env) stepHelperStop(ctx context.Context, m *Manifest, sha string) error {
	if ok, _, err := e.readStep(stepHelperStop, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		return e.verifyHelperGone(ctx)
	}
	intent, _, err := e.readStep(stepHelperStop, "intent", sha)
	if err != nil {
		return err
	}
	if err = e.guard(ctx, m, true, nil); err != nil {
		return err
	}
	if _, runErr := e.checkHelperRunning(ctx); runErr == nil {
		if err = e.writeStep(stepHelperStop, "intent", sha, m.Helper, true); err != nil {
			return err
		}
		if err = e.fault("helper-stop:before-stop"); err != nil {
			return err
		}
		if err = e.Host.Systemctl(ctx, "stop", HelperUnit); err != nil {
			return err
		}
		if err = e.fault("helper-stop:after-stop"); err != nil {
			return err
		}
	} else if !intent {
		return runErr
	}
	if err = e.verifyHelperGone(ctx); err != nil {
		return err
	}
	if err = e.processGuard(false); err != nil {
		return err
	}
	return e.writeStep(stepHelperStop, "done", sha, m.Helper, false)
}

func helperEntry(m *Manifest) ManifestEntry {
	for _, en := range m.Entries {
		if en.Source == UnitDir+"/"+HelperUnit {
			return en
		}
	}
	panic("helper unit entry missing")
}

func (e *Env) stepHelperRestore(ctx context.Context, m *Manifest, sha string) (Record, error) {
	var restored Record
	if ok, detail, err := e.readStep(stepHelperRestore, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &restored)
		}
		return restored, err
	}
	if err := e.guard(ctx, m, false, nil); err != nil {
		return restored, err
	}
	plan := helperEntry(m).Inventory["."]
	orig, err := e.pinned(OriginalHelperUnitCopy, OriginalHelperUnitSHA256)
	if err != nil {
		return restored, err
	}
	content, err := os.ReadFile(e.path(OriginalHelperUnitCopy))
	if err != nil || digest(content) != orig.SHA256 {
		return restored, errors.New("original helper unit changed while reading")
	}
	unit := UnitDir + "/" + HelperUnit
	tmp := UnitDir + "/" + restoreTempName
	if err = e.writeStep(stepHelperRestore, "intent", sha, map[string]any{"from_sha256": RecoveryHelperUnitSHA256, "to_sha256": OriginalHelperUnitSHA256, "mode": plan.Mode}, true); err != nil {
		return restored, err
	}
	cur, err := e.fileRecord(unit, e.rootOnly())
	if err != nil {
		return restored, err
	}
	switch cur.SHA256 {
	case OriginalHelperUnitSHA256:
	case RecoveryHelperUnitSHA256:
		if cur.Device != plan.Device || cur.Inode != plan.Inode {
			return restored, errors.New("recovery helper unit inode differs from plan")
		}
		if ok, err := exists(e.path(tmp)); err != nil {
			return restored, err
		} else if ok {
			t, err := e.fileRecord(tmp, e.rootOnly())
			if err != nil {
				return restored, err
			}
			partial, err := os.ReadFile(e.path(tmp))
			if err != nil || digest(partial) != t.SHA256 || !bytes.HasPrefix(content, partial) {
				return restored, errors.New("foreign helper restore temporary file")
			}
			if err = os.Remove(e.path(tmp)); err != nil {
				return restored, err
			}
		}
		f, err := os.OpenFile(e.path(tmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, 0o600)
		if err != nil {
			return restored, err
		}
		_, err = f.Write(content)
		if err == nil {
			err = f.Chmod(os.FileMode(plan.Mode))
		}
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return restored, err
		}
		if err = e.fault("helper-restore:before-rename"); err != nil {
			return restored, err
		}
		if err = os.Rename(e.path(tmp), e.path(unit)); err != nil {
			return restored, err
		}
		if err = syncDir(e.path(UnitDir)); err != nil {
			return restored, err
		}
	default:
		return restored, errors.New("helper unit is neither the recovery nor the original unit")
	}
	if err = e.fault("helper-restore:before-reload"); err != nil {
		return restored, err
	}
	if err = e.Host.Systemctl(ctx, "daemon-reload", ""); err != nil {
		return restored, err
	}
	if _, err = e.unitIs(ctx, HelperUnit, func(u UnitState) bool {
		return loadedFrom(HelperUnit)(u) && stopped(u) && u.NeedDaemonReload == "no"
	}); err != nil {
		return restored, err
	}
	if restored, err = e.pinned(unit, OriginalHelperUnitSHA256); err != nil {
		return restored, err
	}
	if restored.Mode != plan.Mode || restored.Device != plan.Device {
		return restored, errors.New("restored helper unit mode or filesystem differs")
	}
	return restored, e.writeStep(stepHelperRestore, "done", sha, restored, false)
}

type forwardingResult struct {
	Snapshot json.RawMessage `json:"snapshot"`
	Journal  Inventory       `json:"network_journal"`
}

func (e *Env) verifyVMCTL() error {
	if err := e.noSymlinkAncestors(VMCTL); err != nil {
		return err
	}
	r, err := e.pinned(VMCTL, VMCTLSHA256)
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
	var res forwardingResult
	if ok, detail, err := e.readStep(stepForwarding, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &res)
		}
		return res, err
	}
	intent, _, err := e.readStep(stepForwarding, "intent", sha)
	if err != nil {
		return res, err
	}
	if err = e.guard(ctx, m, false, nil); err != nil {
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
		if err = e.writeStep(stepForwarding, "intent", sha, map[string]string{"config": NetworkConfig, "vmctl_sha256": VMCTLSHA256, "boot_id": BootID}, true); err != nil {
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
		out, err := e.Host.NetworkRecover(ctx)
		if err != nil {
			return res, err
		}
		if err = e.verifyVMCTL(); err != nil {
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
	var plan Inventory
	for _, en := range m.Entries {
		if en.Source == NetworkJournal {
			plan = en.Inventory
		}
	}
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
	if err := e.guard(ctx, m, false, fwd); err != nil {
		return err
	}
	if _, err := e.pinned(UnitDir+"/"+NetworkUnit, NetworkUnitSHA256); err != nil {
		return err
	}
	u, err := e.unitIs(ctx, NetworkUnit, func(u UnitState) bool {
		return loadedFrom(NetworkUnit)(u) && u.ExecStop == "" && u.MainPID == 0 && ((u.ActiveState == "active" && u.SubState == "exited") || u.ActiveState == "inactive") && stopIsolated(u)
	})
	if err != nil {
		return err
	}
	if err = e.writeStep(stepNetworkStop, "intent", sha, map[string]string{"unit": NetworkUnit, "sha256": NetworkUnitSHA256}, true); err != nil {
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
	if err = e.guard(ctx, m, false, fwd); err != nil {
		return err
	}
	return e.writeStep(stepNetworkStop, "done", sha, map[string]bool{"stopped": true}, false)
}

func (e *Env) expectedInventory(en ManifestEntry, restored Record, fwd forwardingResult) Inventory {
	switch en.Mutation {
	case helperRestored:
		return Inventory{".": restored}
	case forwardingRolled:
		return fwd.Journal
	}
	return en.Inventory
}

// ensureAnchor creates (or, with dry, only verifies) one archive anchor through
// a temporary owned name so an interrupted creation is recognizable.
func (e *Env) ensureAnchor(anchor, sha string, dry bool) error {
	owner := map[string]string{"run_id": RunID, "manifest_sha256": sha}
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
	tmp := anchor + anchorCreatingFx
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
	for _, u := range []string{NodeUnit, HelperUnit, NetworkUnit} {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool {
			return stopped(s) && ((s.LoadState == "loaded" && s.DropInPaths == "") || s.LoadState == "not-found")
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Env) stepArchive(ctx context.Context, m *Manifest, sha string, restored Record, fwd forwardingResult) ([]ArchivedEntry, error) {
	var out []ArchivedEntry
	if err := e.guard(ctx, m, false, fwd.Snapshot); err != nil {
		return nil, err
	}
	if err := e.requireStoppedUnits(ctx); err != nil {
		return nil, err
	}
	if err := e.checkLinks(m); err != nil {
		return nil, err
	}
	// Verify every not-yet-started move before the first rename so drift in a
	// later entry refuses before any installation path has been archived.
	for i, en := range m.Entries {
		if !en.Present {
			continue
		}
		if ok, _, err := e.readStep(archiveStep(i), "intent", sha); err != nil {
			return nil, err
		} else if ok {
			continue
		}
		got, err := e.inventory(en.Source, e.entryPolicy(en.EntrySpec), en.Link)
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(got, e.expectedInventory(en, restored, fwd)) {
			return nil, fmt.Errorf("installation path changed since plan: %s", en.Source)
		}
		if ok, err := exists(e.path(en.Target)); err != nil || ok {
			return nil, fmt.Errorf("archive target already exists: %s", en.Target)
		}
		if err = e.checkPlacement(en.EntrySpec); err != nil {
			return nil, err
		}
	}
	if ok, _, err := e.readStep(stepAnchors, "done", sha); err != nil {
		return nil, err
	} else if !ok {
		needed := map[string]bool{}
		for _, en := range m.Entries {
			if en.Present {
				needed[filepath.Dir(en.Target)] = true
			}
		}
		var list []string
		for _, a := range Anchors {
			if needed[a] {
				list = append(list, a)
			}
		}
		if err = e.writeStep(stepAnchors, "intent", sha, list, true); err != nil {
			return nil, err
		}
		for _, dry := range []bool{true, false} {
			for _, a := range list {
				if err = e.noSymlinkAncestors(a); err != nil {
					return nil, err
				}
				if err = e.ensureAnchor(a, sha, dry); err != nil {
					return nil, err
				}
			}
		}
		if err = e.writeStep(stepAnchors, "done", sha, list, false); err != nil {
			return nil, err
		}
	}
	for i, en := range m.Entries {
		step := archiveStep(i)
		if !en.Present {
			if ok, err := exists(e.path(en.Source)); err != nil || ok {
				return nil, fmt.Errorf("optional path appeared after plan: %s", en.Source)
			}
			out = append(out, ArchivedEntry{Source: en.Source, Target: en.Target})
			continue
		}
		want := e.expectedInventory(en, restored, fwd)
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
			return nil, err
		} else if ok {
			if !bytes.Equal(detail, canonical(binding)) {
				return nil, fmt.Errorf("archive completion differs for %s", en.Source)
			}
			if err = verifyTarget(); err != nil {
				return nil, err
			}
			continue
		}
		intent, detail, err := e.readStep(step, "intent", sha)
		if err != nil {
			return nil, err
		}
		if intent && !bytes.Equal(detail, canonical(binding)) {
			return nil, fmt.Errorf("archive intent differs for %s", en.Source)
		}
		if err = e.guard(ctx, m, false, fwd.Snapshot); err != nil {
			return nil, err
		}
		srcOK, err := exists(e.path(en.Source))
		if err != nil {
			return nil, err
		}
		tgtOK, err := exists(e.path(en.Target))
		if err != nil {
			return nil, err
		}
		if !intent && (!srcOK || tgtOK) {
			return nil, fmt.Errorf("unrecorded archive state for %s", en.Source)
		}
		if srcOK {
			if tgtOK {
				return nil, fmt.Errorf("both archive source and target exist for %s", en.Source)
			}
			got, err := e.inventory(en.Source, policy, en.Link)
			if err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(got, want) {
				return nil, fmt.Errorf("installation path changed since plan: %s", en.Source)
			}
			anchor, err := e.inventoryRoot(filepath.Dir(en.Target))
			if err != nil {
				return nil, err
			}
			if anchor.Device != got["."].Device {
				return nil, fmt.Errorf("refusing cross-device archive of %s", en.Source)
			}
			if err = e.checkPlacement(en.EntrySpec); err != nil {
				return nil, err
			}
			if !intent {
				if err = e.writeStep(step, "intent", sha, binding, true); err != nil {
					return nil, err
				}
			}
			if err = e.fault("archive:before-rename:" + en.Source); err != nil {
				return nil, err
			}
			if err = e.Rename(e.path(en.Source), e.path(en.Target)); err != nil {
				return nil, fmt.Errorf("exclusive archive rename refused for %s: %w", en.Source, err)
			}
			if err = syncDir(e.path(filepath.Dir(en.Source))); err != nil {
				return nil, err
			}
			if err = syncDir(e.path(filepath.Dir(en.Target))); err != nil {
				return nil, err
			}
			if err = e.fault("archive:after-rename:" + en.Source); err != nil {
				return nil, err
			}
		} else if !tgtOK {
			return nil, fmt.Errorf("archive source and target both missing for %s", en.Source)
		}
		if err = verifyTarget(); err != nil {
			return nil, err
		}
		if err = e.writeStep(step, "done", sha, binding, false); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (e *Env) unitsNotFound(ctx context.Context) error {
	for _, u := range []string{NodeUnit, HelperUnit, NetworkUnit} {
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
	if err := e.guard(ctx, m, false, fwd); err != nil {
		return err
	}
	if err := e.writeStep(stepUnitsUnloaded, "intent", sha, []string{NodeUnit, HelperUnit, NetworkUnit}, true); err != nil {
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

func (e *Env) stepAccount(ctx context.Context, m *Manifest, sha string, fwd json.RawMessage) error {
	if ok, _, err := e.readStep(stepAccount, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		a, err := e.Host.Account(ctx)
		if err != nil || !a.absent() {
			return errors.New("service account reappeared")
		}
		return nil
	}
	intent, _, err := e.readStep(stepAccount, "intent", sha)
	if err != nil {
		return err
	}
	if err = e.guard(ctx, m, false, fwd); err != nil {
		return err
	}
	a, err := e.Host.Account(ctx)
	if err != nil {
		return err
	}
	if !intent {
		if !reflect.DeepEqual(a, m.Account) {
			return errors.New("service account changed since plan")
		}
		if err = e.writeStep(stepAccount, "intent", sha, m.Account, true); err != nil {
			return err
		}
	}
	if a.User != nil {
		if !reflect.DeepEqual(a, m.Account) {
			return errors.New("service account changed since plan")
		}
		if err = e.Host.RemoveAccount(ctx, "user"); err != nil {
			return err
		}
		if err = e.fault("account:after-userdel"); err != nil {
			return err
		}
		if a, err = e.Host.Account(ctx); err != nil {
			return err
		}
	}
	if a.User != nil || len(a.UIDNames) != 0 || len(a.PrimaryGroupUsers) != 0 {
		return errors.New("service user still present after userdel")
	}
	if a.Group != nil {
		if a.Group.GID != ServiceGID || len(a.Group.Members) != 0 || !reflect.DeepEqual(a.GIDNames, []string{ServiceName}) {
			return errors.New("service group changed")
		}
		if err = e.Host.RemoveAccount(ctx, "group"); err != nil {
			return err
		}
		if a, err = e.Host.Account(ctx); err != nil {
			return err
		}
	}
	if !a.absent() {
		return errors.New("service account remains")
	}
	if ok, err := exists(e.path(ServiceHome)); err != nil || ok {
		return errors.New("service account home appeared")
	}
	return e.writeStep(stepAccount, "done", sha, map[string]bool{"removed": true}, false)
}

func (e *Env) finish(ctx context.Context, m *Manifest, sha string, restored Record, fwd forwardingResult, archived []ArchivedEntry) (*Receipt, error) {
	if err := e.guard(ctx, m, false, fwd.Snapshot); err != nil {
		return nil, err
	}
	if err := e.verifyHelperGone(ctx); err != nil {
		return nil, err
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
	a, err := e.Host.Account(ctx)
	if err != nil || !a.absent() {
		return nil, errors.New("service account remains")
	}
	now, err := e.Host.RunningServices(ctx)
	if err != nil {
		return nil, err
	}
	// A plan-time service the teardown never acted on that is gone now must
	// have exited by itself cleanly (an on-demand daemon's idle exit, such as
	// fwupd.service); it is recorded, anything else refuses (LAB-56).
	idle, err := idleexit.Stopped(m.RunningServices, now, func(s string) bool { return s == HelperUnit }, func(s string) (idleexit.Observation, error) {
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
	if have[HelperUnit] || have[NodeUnit] || have[RecoveryCPUnit] {
		return nil, errors.New("installation service running")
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
	r := &Receipt{
		Version: ReceiptVersion, Scope: scope, RunID: RunID, WitnessRunID: WitnessRunID, VMUUID: VMUUID, BootID: BootID, ManifestSHA256: sha,
		HelperStopped: m.Helper, HelperUnitRestoredSHA256: restored.SHA256, ForwardingSnapshot: fwd.Snapshot, NetworkUnitStopped: true,
		Archived: archived, Anchors: anchors, ServicesAbsent: true, InstallPathsAbsent: true, AccountAbsent: true, ForwardingRemoved: true,
		SchemaActions: "none", RetainedSchema: RetainedSchema, RetainedBackupSHA256: BackupDumpSHA256, FailedReportSHA256: FailedReportSHA256,
		TypedReceiptsSHA256: TypedReceiptsSHA256, RunningServicesAdded: added, RunningServicesIdleExited: idle, OriginalRunPassed: false, RuntimeAcceptance: false,
		IndependentObservation: "required: this receipt is the executor's own record, not the witness absence observation",
	}
	p := StateDir + "/" + receiptName
	if ok, err := exists(e.path(p)); err != nil {
		return nil, err
	} else if ok {
		var prior Receipt
		if err = e.readPrivate(p, &prior); err != nil {
			return nil, err
		}
		prior.RunningServicesAdded, r.RunningServicesAdded = nil, nil
		prior.RunningServicesIdleExited, r.RunningServicesIdleExited = nil, nil
		if !reflect.DeepEqual(canonical(prior), canonical(r)) {
			return nil, errors.New("existing teardown receipt differs")
		}
		if err = e.readPrivate(p, &prior); err != nil {
			return nil, err
		}
		return &prior, nil
	}
	if err = e.writeNew(p, r); err != nil {
		return nil, err
	}
	return r, nil
}

// WriteJSON prints one compact JSON line.
func WriteJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}
