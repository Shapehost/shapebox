//go:build linux

package d03teardown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/ccycv/agents-cloud/internal/idleexit"
)

// ---------- fake host ----------

type fakeHost struct {
	env           *Env
	id            HostIdentity
	units         map[string]UnitState
	helperRunning bool
	helperProc    Process
	exeSHA        string
	extra         []Process
	residue       bool
	netns         []string
	mounts        []string
	fw            FirewallState
	fwd           string // prepared | rolled_back | interrupted
	drainErr      error
	workspaceErr  error
	account       AccountState
	running       []string
	// exits are the ServiceExit observations of unrelated services
	// (none: the unit is unknown); exitReads records every read.
	exits     map[string]idleexit.Observation
	exitReads []string
	stops     map[string]int
	recovers  int
	reloads   int
}

var before = json.RawMessage(`{"boot_id":"` + BootID + `","values":{"ip_forward":0}}`)
var target = json.RawMessage(`{"boot_id":"` + BootID + `","values":{"ip_forward":1}}`)

func newFakeHost(e *Env) *fakeHost {
	h := &fakeHost{env: e, id: HostIdentity{Hostname, VMUUID, BootID}, helperRunning: true, exeSHA: HelperExeSHA256, fwd: "prepared", stops: map[string]int{}}
	h.helperProc = Process{PID: HelperPID, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{ServiceGID, ServiceGID, ServiceGID, ServiceGID}, StartTicks: HelperStartTicks, Exe: HelperExe, Cmdline: []string{HelperExe, "helper-recovery", "--config", HelperConfig}, Cgroup: HelperCgroup}
	loaded := func(u string, active, sub string, pid int) UnitState {
		return UnitState{LoadState: "loaded", ActiveState: active, SubState: sub, MainPID: pid, FragmentPath: UnitDir + "/" + u, NeedDaemonReload: "no"}
	}
	h.units = map[string]UnitState{
		NodeUnit:        loaded(NodeUnit, "inactive", "dead", 0),
		NetworkUnit:     loaded(NetworkUnit, "active", "exited", 0),
		RecoveryCPUnit:  {LoadState: "not-found", ActiveState: "inactive", SubState: "dead"},
		ObjectStoreUnit: {LoadState: "loaded", ActiveState: "active", SubState: "running", MainPID: 1011, FragmentPath: UnitDir + "/" + ObjectStoreUnit},
	}
	h.units[HelperUnit] = loaded(HelperUnit, "active", "running", HelperPID)
	h.units[HelperUnit] = func(u UnitState) UnitState { u.Restart = "no"; return u }(h.units[HelperUnit])
	h.account = expectedAccount()
	h.running = []string{ObjectStoreUnit, HelperUnit, "ssh.service"}
	return h
}

func (h *fakeHost) Identity(context.Context) (HostIdentity, error) { return h.id, nil }
func (h *fakeHost) Unit(_ context.Context, n string) (UnitState, error) {
	u, ok := h.units[n]
	if !ok {
		return u, errors.New("unknown unit")
	}
	return u, nil
}
func (h *fakeHost) Systemctl(_ context.Context, action, unit string) error {
	switch action {
	case "stop":
		h.stops[unit]++
		u := h.units[unit]
		u.ActiveState, u.SubState, u.MainPID = "inactive", "dead", 0
		h.units[unit] = u
		if unit == HelperUnit {
			h.helperRunning = false
			os.RemoveAll(h.env.path(HelperRuntimeDir))
			h.running = remove(h.running, HelperUnit)
		}
	case "reset-failed":
		u := h.units[unit]
		if u.ActiveState == "failed" {
			u.ActiveState = "inactive"
		}
		h.units[unit] = u
	case "daemon-reload":
		h.reloads++
		for _, n := range []string{NodeUnit, HelperUnit, NetworkUnit} {
			u := h.units[n]
			if ok, _ := exists(h.env.path(UnitDir + "/" + n)); ok {
				u.LoadState, u.FragmentPath = "loaded", UnitDir+"/"+n
			} else {
				u.LoadState, u.FragmentPath = "not-found", ""
			}
			u.NeedDaemonReload = "no"
			h.units[n] = u
		}
	default:
		return errors.New("unexpected systemctl")
	}
	return nil
}
func remove(s []string, v string) []string {
	out := []string{}
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
func (h *fakeHost) RunningServices(context.Context) ([]string, error) {
	return append([]string(nil), h.running...), nil
}
func (h *fakeHost) ServiceExit(_ context.Context, name string) (idleexit.Observation, error) {
	h.exitReads = append(h.exitReads, name)
	if o, ok := h.exits[name]; ok {
		return o, nil
	}
	return idleexit.Observation{}, errors.New("systemctl show " + name + " failed: unit unknown")
}
func (h *fakeHost) Self() int { return 4000 }
func (h *fakeHost) Processes() ([]Process, error) {
	ps := []Process{
		{PID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/lib/systemd/systemd", Cgroup: "/init.scope"},
		{PID: 3999, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/bash", Cmdline: []string{"sh", "-c", "teardown"}, Cgroup: "/system.slice/qemu-guest-agent.service"},
		{PID: 4000, PPID: 3999, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: Stage + "/private/teardown/lab-d03-teardown", Cgroup: "/system.slice/qemu-guest-agent.service"},
		{PID: 1011, PPID: 1, UIDs: []uint32{61003, 61003, 61003, 61003}, GIDs: []uint32{61003, 61003, 61003, 61003}, Exe: "/usr/local/bin/agents-cloud-local-store-weed", Cgroup: "/system.slice/" + ObjectStoreUnit},
	}
	if h.helperRunning {
		ps = append(ps, h.helperProc)
	}
	return append(ps, h.extra...), nil
}
func (h *fakeHost) ExeSHA256(pid int) (string, error) {
	if pid == HelperPID && h.helperRunning {
		return h.exeSHA, nil
	}
	return "", errors.New("no process")
}
func (h *fakeHost) CgroupResidue(string) (bool, bool, error) {
	return h.helperRunning || h.residue, h.helperRunning || h.residue, nil
}
func (h *fakeHost) Netns() ([]string, error) { return h.netns, nil }
func (h *fakeHost) Mounts() ([]string, error) {
	return append([]string{"/", DataRoot}, h.mounts...), nil
}
func (h *fakeHost) Firewall(context.Context) (FirewallState, error) { return h.fw, nil }
func (h *fakeHost) ForwardingPrepared(context.Context) error {
	if h.fwd != "prepared" {
		return errors.New("not prepared")
	}
	return nil
}
func (h *fakeHost) ForwardingRolledBack(context.Context) (json.RawMessage, error) {
	if h.fwd != "rolled_back" {
		return nil, errors.New("not rolled back")
	}
	return before, nil
}
func (h *fakeHost) ObserveForwarding(context.Context) (json.RawMessage, error) {
	if h.fwd == "rolled_back" {
		return before, nil
	}
	return target, nil
}
func (h *fakeHost) RuntimeDrained(context.Context) error   { return h.drainErr }
func (h *fakeHost) WorkspaceDrained(context.Context) error { return h.workspaceErr }
func (h *fakeHost) NetworkRecover(context.Context) ([]byte, error) {
	h.recovers++
	if h.units[NodeUnit].ActiveState != "inactive" || h.units[HelperUnit].ActiveState != "inactive" || h.fwd != "prepared" {
		return nil, errors.New("network-recover refused")
	}
	dir := h.env.path(NetworkJournal + "/" + BootID)
	if err := os.WriteFile(dir+"/rollback.json", []byte(`{"version":1,"config_sha256":"x"}`), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(dir+"/rolled-back.json", []byte("{\"version\":1}\n"), 0o600); err != nil {
		return nil, err
	}
	h.fwd = "rolled_back"
	return []byte(`{"scope":"owned_same_boot_forwarding","status":"rolled_back"}` + "\n"), nil
}
func (h *fakeHost) Account(context.Context) (AccountState, error) {
	b, _ := json.Marshal(h.account)
	var a AccountState
	json.Unmarshal(b, &a)
	return a, nil
}
func (h *fakeHost) RemoveAccount(_ context.Context, kind string) error {
	switch kind {
	case "user":
		if h.account.User == nil {
			return errors.New("userdel: no user")
		}
		h.account.User, h.account.UIDNames, h.account.PrimaryGroupUsers = nil, nil, nil
	case "group":
		if h.account.Group == nil {
			return errors.New("groupdel: no group")
		}
		h.account.Group, h.account.GIDNames = nil, nil
	default:
		return errors.New("bad kind")
	}
	return nil
}

// ---------- fixture ----------

type fixture struct {
	t    *testing.T
	env  *Env
	host *fakeHost
}

func (f *fixture) dir(p string, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(f.env.path(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.env.path(p), mode); err != nil {
		f.t.Fatal(err)
	}
}
func (f *fixture) file(p, content string, mode os.FileMode) string {
	f.t.Helper()
	os.MkdirAll(filepath.Dir(f.env.path(p)), 0o755)
	if err := os.WriteFile(f.env.path(p), []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.env.path(p), mode); err != nil {
		f.t.Fatal(err)
	}
	return digest([]byte(content))
}
func (f *fixture) chown(p string, uid, gid int) {
	f.t.Helper()
	if err := os.Lchown(f.env.path(p), uid, gid); err != nil {
		f.t.Fatal(err)
	}
}

func setPin(t *testing.T, p *string, v string) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	e := &Env{Root: root, Rename: renameNoReplace, MountID: mountID}
	f := &fixture{t: t, env: e}
	f.host = newFakeHost(e)
	e.Host = f.host
	for _, d := range []string{"/etc", UnitDir, WantsDir, "/opt", "/var", "/var/lib", DataRoot, DataRoot + "/runs", DataRoot + "/reports", "/run"} {
		f.dir(d, 0o755)
	}
	f.dir("/opt/agents-cloud-lab", 0o700)
	f.dir(Stage, 0o700)
	f.dir(Stage+"/bin", 0o755)
	f.dir(Stage+"/private", 0o700)
	f.dir(HelperRuntimeDir, 0o750)
	f.dir("/opt/agents-cloud-lab/delivery-e6c21ba-20261116", 0o700)
	f.dir(DataRoot+"/linux-images/candidate-YtRcg9uJ", 0o755)

	setPin(t, &NodeUnitSHA256, f.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode\n", 0o644))
	setPin(t, &RecoveryHelperUnitSHA256, f.file(UnitDir+"/"+HelperUnit, "[Unit]\nrecovery helper\n", 0o644))
	setPin(t, &NetworkUnitSHA256, f.file(UnitDir+"/"+NetworkUnit, "[Unit]\nnetwork\n", 0o644))
	f.file(ProposedHelperUnit, "[Unit]\nrecovery helper\n", 0o600)
	setPin(t, &OriginalHelperUnitSHA256, f.file(OriginalHelperUnitCopy, "[Unit]\noriginal helper\n", 0o600))
	for _, u := range []string{NodeUnit, HelperUnit} {
		if err := os.Symlink(UnitDir+"/"+u, f.env.path(WantsDir+"/"+u)); err != nil {
			t.Fatal(err)
		}
	}
	setPin(t, &HelperExeSHA256, f.file(HelperExe, "helper-binary", 0o555))
	f.host.exeSHA = HelperExeSHA256
	setPin(t, &ControlPlaneSHA256, f.file(ControlPlaneExe, "cp-binary", 0o555))
	setPin(t, &VMCTLSHA256, f.file(VMCTL, "vmctl-binary", 0o555))
	setPin(t, &FailedTerminalExeSHA256, f.file(FailedTerminalExe, "terminal-binary", 0o555))
	setPin(t, &HelperConfigSHA256, f.file(HelperConfig, `{"recovery":true}`, 0o600))
	setPin(t, &TypedReceiptsSHA256, f.file(TypedReceipts, `{"cleanup":{},"peer":{}}`, 0o600))

	releaseContent := "installed-node-agent"
	setPin(t, &ReleaseSHA256, digest([]byte(releaseContent)))
	release := ReleaseRoot + "/releases/" + ReleaseSHA256 + "/node-agent"
	f.dir(ReleaseRoot, 0o755)
	f.file(release, releaseContent, 0o555)
	planSHA := strings.Repeat("c", 64)
	f.dir(ConfigRoot, 0o700)
	files := map[string]string{
		NetworkConfig:                      f.file(NetworkConfig, `{"version":1,"data_dir":"`+DataRoot+`","plan_sha256":"`+planSHA+`"}`, 0o600),
		ConfigRoot + "/node.json":          f.file(ConfigRoot+"/node.json", `{"node":true}`, 0o600),
		ConfigRoot + "/ticket":             f.file(ConfigRoot+"/ticket", "ticket", 0o600),
		ConfigRoot + "/helper.json":        f.file(ConfigRoot+"/helper.json", `{"helper":true}`, 0o600),
		ConfigRoot + "/smoke-profile.json": f.file(ConfigRoot+"/smoke-profile.json", `{"workspace":"`+ManagedRun+`/runtime"}`, 0o600),
		UnitDir + "/" + NodeUnit:           NodeUnitSHA256,
		UnitDir + "/" + HelperUnit:         OriginalHelperUnitSHA256,
		release:                            ReleaseSHA256,
	}
	f.dir(WorkDir, 0o700)
	f.file(WorkDir+"/apply-plan.json", `{"plan":1}`, 0o600)
	f.file(WorkDir+"/tls-key.pem", "key", 0o600)
	f.dir(WorkDir+"/issuer", 0o700)
	f.file(WorkDir+"/issuer/ca.pem", "ca", 0o600)
	f.dir(MountTarget, 0o700)
	f.dir(NodeState, 0o700)
	f.file(NodeState+"/identity.json", `{"id":1}`, 0o600)
	for _, tk := range RecoveryTickets {
		f.file(NodeState+"/"+tk, `{"redeemed":true}`, 0o600)
		f.chown(NodeState+"/"+tk, ServiceUID, ServiceGID)
	}
	f.chown(NodeState+"/identity.json", ServiceUID, ServiceGID)
	f.chown(NodeState, ServiceUID, ServiceGID)
	f.dir(InstallJournal, 0o700)
	type rec struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256,omitempty"`
	}
	var list []rec
	for p, s := range files {
		if p == ConfigRoot+"/ticket" {
			s = "" // the installer journals secret inputs without a hash
		}
		list = append(list, rec{p, s})
	}
	complete, _ := json.Marshal(map[string]any{"version": 1, "plan_sha256": planSHA, "files": list, "state": rec{Path: NodeState}, "mount_target": rec{Path: MountTarget}})
	f.file(InstallJournal+"/complete.json", string(complete), 0o600)
	f.file(InstallJournal+"/intent.json", `{"plan_sha256":"`+planSHA+`"}`, 0o600)
	f.dir(NetworkJournal+"/"+BootID, 0o700)
	f.file(NetworkJournal+"/"+BootID+"/intent.json", `{"version":1}`, 0o600)
	f.file(NetworkJournal+"/"+BootID+"/complete.json", `{"version":1}`, 0o600)
	f.dir(ManagedRun+"/runtime/fleet/owner", 0o700)
	f.chown(ManagedRun+"/runtime/fleet", 0, ServiceGID)
	f.file(ManagedRun+"/profile.json", `{"profile":1}`, 0o600)
	f.file(ManagedRun+"/runtime/fleet/owner/history.json", `{"history":[1,2]}`, 0o600)
	f.file(ManagedRun+"/runtime/fleet/owner/tombstone.json", `{"deleted":true}`, 0o600)
	f.chown(ManagedRun+"/runtime/fleet/owner/tombstone.json", RuntimeUIDBase+3, RuntimeUIDBase+3)
	// Fixture root tree as observed on lab02: busybox plus three applet links.
	f.dir(ManagedRun+"/tree/bin", 0o755)
	f.file(ManagedRun+"/tree/bin/busybox", "busybox-binary", 0o755)
	for _, applet := range []string{"mount", "sh", "sleep"} {
		if err := os.Symlink("busybox", f.env.path(ManagedRun+"/tree/bin/"+applet)); err != nil {
			t.Fatal(err)
		}
	}

	f.dir(ReportDir, 0o755)
	setPin(t, &FailedReportSHA256, f.file(FailedReport, `{"passed":false}`, 0o644))
	f.file(ReportDir+"/service.log", "log\n", 0o644)
	f.dir(BackupRoot+"/attempt-1", 0o700)
	f.file(BackupRoot+"/attempt-1/receipt.json", `{"validated":false}`, 0o600)
	f.dir(BackupRoot+"/attempt-2", 0o700)
	setPin(t, &BackupDumpSHA256, f.file(BackupDump, "PGDMP-dump", 0o600))
	f.file(BackupRoot+"/attempt-2/receipt.json", `{"validated":true}`, 0o600)
	return f
}

// otherMount makes one logical path report a different mount identity, as a
// bind mount or separate filesystem would.
func (f *fixture) otherMount(logical string) {
	orig := f.env.MountID
	f.env.MountID = func(p string) (uint64, error) {
		id, err := orig(p)
		if p == f.env.path(logical) {
			id++
		}
		return id, err
	}
}

func (f *fixture) plan() string {
	f.t.Helper()
	sha, _, err := f.env.Plan(context.Background(), BootID)
	if err != nil {
		f.t.Fatal(err)
	}
	return sha
}

func (f *fixture) assertComplete(r *Receipt) {
	t := f.t
	t.Helper()
	for _, s := range Allowlist() {
		if ok, _ := exists(f.env.path(s.Source)); ok {
			t.Fatalf("source remains: %s", s.Source)
		}
		if ok, _ := exists(f.env.path(s.Target)); !ok {
			t.Fatalf("archive missing: %s", s.Target)
		}
	}
	got, err := os.ReadFile(f.env.path(Anchors[0] + "/" + HelperUnit))
	if err != nil || string(got) != "[Unit]\noriginal helper\n" {
		t.Fatal("archived helper unit is not the restored original", err)
	}
	for _, tk := range RecoveryTickets {
		if ok, _ := exists(f.env.path(Anchors[3] + "/service-agent/" + tk)); !ok {
			t.Fatal("consumed ticket not archived", tk)
		}
	}
	for _, n := range []string{"rollback.json", "rolled-back.json"} {
		if ok, _ := exists(f.env.path(Anchors[3] + "/service-network/" + BootID + "/" + n)); !ok {
			t.Fatal("rollback journal not archived")
		}
	}
	for _, p := range []string{FailedReport, BackupDump, TypedReceipts, OriginalHelperUnitCopy, "/opt/agents-cloud-lab/delivery-e6c21ba-20261116", DataRoot + "/linux-images/candidate-YtRcg9uJ"} {
		if ok, _ := exists(f.env.path(p)); !ok {
			t.Fatal("preserved path missing", p)
		}
	}
	if !f.host.account.absent() || f.host.helperRunning || f.host.fwd != "rolled_back" || f.host.recovers != 1 || f.host.stops[HelperUnit] != 1 {
		t.Fatalf("host not torn down exactly once: %+v", f.host)
	}
	for _, u := range []string{NodeUnit, HelperUnit, NetworkUnit} {
		if f.host.units[u].LoadState != "not-found" {
			t.Fatal("unit still loaded", u)
		}
	}
	if !r.ServicesAbsent || !r.InstallPathsAbsent || !r.AccountAbsent || !r.ForwardingRemoved || r.SchemaActions != "none" || r.OriginalRunPassed || r.RuntimeAcceptance || r.HelperUnitRestoredSHA256 != OriginalHelperUnitSHA256 {
		t.Fatalf("receipt: %+v", r)
	}
	if f.host.units[ObjectStoreUnit].MainPID != 1011 {
		t.Fatal("object store touched")
	}
}

// ---------- tests ----------

func TestPlanApplyCompletesAndReplays(t *testing.T) {
	f := newFixture(t)
	planInodes := map[string]Record{}
	sha, m, err := f.env.Plan(context.Background(), BootID)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range m.Entries {
		if !en.Present {
			t.Fatal("fixture entry absent", en.Source)
		}
		planInodes[en.Target] = en.Inventory["."]
	}
	if !reflect.DeepEqual(m.InstallFileDrift, []string{UnitDir + "/" + HelperUnit}) {
		t.Fatal("expected only the recovery helper unit drift", m.InstallFileDrift)
	}
	if !reflect.DeepEqual(m.InstallSecretInputs, []string{ConfigRoot + "/ticket"}) {
		t.Fatal("expected the ticket as the only unhashed secret input", m.InstallSecretInputs)
	}
	if f.host.stops[HelperUnit] != 0 || f.host.recovers != 0 {
		t.Fatal("plan mutated host")
	}
	r, err := f.env.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertComplete(r)
	for target, rec := range planInodes {
		if target == Anchors[0]+"/"+HelperUnit {
			continue // restored by atomic replacement, bound by its restore record
		}
		s, err := os.Lstat(f.env.path(target))
		if err != nil {
			t.Fatal(err)
		}
		if s.Sys().(*syscall.Stat_t).Ino != rec.Inode {
			t.Fatal("archive did not preserve inode", target)
		}
	}
	again, err := f.env.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(canonical(again), canonical(r)) || f.host.recovers != 1 || f.host.stops[HelperUnit] != 1 {
		t.Fatal("replay was not idempotent")
	}
	if _, _, err = f.env.Plan(context.Background(), BootID); err == nil {
		t.Fatal("second plan accepted for a one-run tool")
	}
}

func TestApplyResumesAfterInterruption(t *testing.T) {
	points := []string{
		"helper-stop:before-stop", "helper-stop:after-stop", "helper-restore:before-rename", "helper-restore:before-reload",
		"forwarding:before-recover", "forwarding:after-recover", "anchor:before-rename:" + Anchors[1],
		"archive:before-rename:" + WorkDir, "archive:after-rename:" + ConfigRoot, "archive:after-rename:" + ManagedRun, "account:after-userdel",
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			f := newFixture(t)
			sha := f.plan()
			fired := false
			f.env.Fault = func(p string) error {
				if p == point && !fired {
					fired = true
					return errors.New("injected interruption")
				}
				return nil
			}
			if _, err := f.env.Apply(context.Background(), sha); err == nil || !fired {
				t.Fatal("interruption not reached", err)
			}
			r, err := f.env.Apply(context.Background(), sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertComplete(r)
		})
	}
}

func TestPlanRefusals(t *testing.T) {
	cases := map[string]func(*fixture){
		"other boot":         func(f *fixture) { f.host.id.BootID = "00000000-0000-0000-0000-000000000009" },
		"other host":         func(f *fixture) { f.host.id.Hostname = "agents-cloud-m0-01" },
		"other vm uuid":      func(f *fixture) { f.host.id.ProductUUID = ParentQuarantinedVMUUID },
		"helper start ticks": func(f *fixture) { f.host.helperProc.StartTicks++ },
		"helper exe hash":    func(f *fixture) { f.host.exeSHA = strings.Repeat("0", 64) },
		"helper not running": func(f *fixture) { f.host.helperRunning = false },
		"helper unit restarted": func(f *fixture) {
			u := f.host.units[HelperUnit]
			u.Restart = "on-failure"
			f.host.units[HelperUnit] = u
		},
		"helper descendant": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21000, PPID: HelperPID, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/sleep"})
		},
		"helper cgroup member": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21001, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/sleep", Cgroup: HelperCgroup + "/supervisor"})
		},
		"service uid process": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21002, PPID: 1, UIDs: []uint32{ServiceUID, ServiceUID, ServiceUID, ServiceUID}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/cat"})
		},
		"runtime uid process": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21003, PPID: 1, UIDs: []uint32{200004, 200004, 200004, 200004}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/cat"})
		},
		"vmm process": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21004, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/srv/firecracker-v1"})
		},
		"process using work dir": func(f *fixture) {
			f.host.extra = append(f.host.extra, Process{PID: 21005, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/tail", Cmdline: []string{"tail", "-f", WorkDir + "/server.log"}})
		},
		"restricted cp loaded": func(f *fixture) {
			f.host.units[RecoveryCPUnit] = UnitState{LoadState: "loaded", ActiveState: "active", MainPID: 19833}
		},
		"node running": func(f *fixture) {
			u := f.host.units[NodeUnit]
			u.ActiveState, u.MainPID = "active", 5
			f.host.units[NodeUnit] = u
		},
		"forwarding rolled back":         func(f *fixture) { f.host.fwd = "rolled_back" },
		"forwarding interrupted":         func(f *fixture) { f.host.fwd = "interrupted" },
		"workspace not drained":          func(f *fixture) { f.host.workspaceErr = errors.New("unfinished checkpoint lineage") },
		"firewall rule":                  func(f *fixture) { f.host.fw.NftablesLines = 3 },
		"managed netns":                  func(f *fixture) { f.host.netns = []string{"ac-0a509735"} },
		"mount under source":             func(f *fixture) { f.host.mounts = []string{MountTarget} },
		"source on another mount":        func(f *fixture) { f.otherMount(WorkDir) },
		"anchor holder on another mount": func(f *fixture) { f.otherMount("/var/lib") },
		"writable source parent":         func(f *fixture) { os.Chmod(f.env.path(DataRoot+"/runs"), 0o775) },
		"foreign-owned anchor holder":    func(f *fixture) { f.chown("/opt", 1000, 0) },
		"helper stop propagates to unrelated unit": func(f *fixture) {
			u := f.host.units[HelperUnit]
			u.Coupled = []string{"RequiredBy:" + ObjectStoreUnit}
			f.host.units[HelperUnit] = u
		},
		"helper upheld": func(f *fixture) {
			u := f.host.units[HelperUnit]
			u.Coupled = []string{"UpheldBy:" + NodeUnit}
			f.host.units[HelperUnit] = u
		},
		"network stop starts a unit": func(f *fixture) {
			u := f.host.units[NetworkUnit]
			u.Coupled = []string{"OnSuccess:other.service"}
			f.host.units[NetworkUnit] = u
		},
		"symlink in tree": func(f *fixture) {
			os.Symlink("/etc/shadow", f.env.path(WorkDir+"/escape"))
		},
		"hardlink in tree": func(f *fixture) {
			os.Link(f.env.path(WorkDir+"/tls-key.pem"), f.env.path(DataRoot+"/linux-images/key-copy"))
		},
		"fifo in tree": func(f *fixture) { syscall.Mkfifo(f.env.path(NodeState+"/pipe"), 0o600) },
		"foreign owner": func(f *fixture) {
			f.chown(WorkDir+"/apply-plan.json", 1234, 1234)
		},
		"runtime owner outside run": func(f *fixture) {
			f.chown(WorkDir+"/apply-plan.json", RuntimeUIDBase, RuntimeUIDBase)
		},
		"symlinked source ancestor": func(f *fixture) {
			os.Rename(f.env.path(DataRoot+"/runs"), f.env.path(DataRoot+"/runs-real"))
			os.Symlink(f.env.path(DataRoot+"/runs-real"), f.env.path(DataRoot+"/runs"))
		},
		"unexpected unit link": func(f *fixture) {
			f.dir(UnitDir+"/default.target.wants", 0o755)
			os.Symlink(UnitDir+"/"+NetworkUnit, f.env.path(UnitDir+"/default.target.wants/"+NetworkUnit))
		},
		"foreign enablement target": func(f *fixture) {
			os.Remove(f.env.path(WantsDir + "/" + NodeUnit))
			os.Symlink("/usr/lib/systemd/system/"+NodeUnit, f.env.path(WantsDir+"/"+NodeUnit))
		},
		"unit drop-in":         func(f *fixture) { f.dir(UnitDir+"/"+HelperUnit+".d", 0o755) },
		"shadow vendor unit":   func(f *fixture) { f.file("/usr/lib/systemd/system/"+NodeUnit, "x", 0o644) },
		"anchor exists":        func(f *fixture) { f.dir(Anchors[1], 0o700) },
		"target collision":     func(f *fixture) { f.dir(Anchors[3]+".creating", 0o700) },
		"account shell":        func(f *fixture) { f.host.account.User.Shell = "/bin/bash" },
		"account extra member": func(f *fixture) { f.host.account.Group.Members = []string{"ubuntu"} },
		"account home exists":  func(f *fixture) { f.dir(ServiceHome, 0o755) },
		"ticket missing":       func(f *fixture) { os.Remove(f.env.path(NodeState + "/" + RecoveryTickets[0])) },
		"failed report changed": func(f *fixture) {
			f.file(FailedReport, `{"passed":true}`, 0o644)
		},
		"backup dump changed": func(f *fixture) { f.file(BackupDump, "other", 0o600) },
		"original helper copy changed": func(f *fixture) {
			f.file(OriginalHelperUnitCopy, "tampered", 0o600)
		},
		"installed file outside allowlist": func(f *fixture) {
			f.file(InstallJournal+"/complete.json", `{"plan_sha256":"`+strings.Repeat("c", 64)+`","files":[{"path":"/usr/local/bin/x","sha256":"`+strings.Repeat("d", 64)+`"}],"state":{"path":"`+NodeState+`"},"mount_target":{"path":"`+MountTarget+`"}}`, 0o600)
		},
		"network config foreign data dir": func(f *fixture) {
			f.file(NetworkConfig, `{"version":1,"data_dir":"/srv","plan_sha256":"`+strings.Repeat("c", 64)+`"}`, 0o600)
		},
		"extra network journal": func(f *fixture) {
			f.file(NetworkJournal+"/"+BootID+"/rollback.json", `{}`, 0o600)
		},
		"required path missing": func(f *fixture) { os.RemoveAll(f.env.path(InstallJournal)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			_, _, err := f.env.Plan(context.Background(), BootID)
			if err == nil {
				t.Fatal("plan accepted")
			}
			t.Log(err)
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("manifest written on refusal")
			}
			if len(f.host.stops) != 0 || f.host.recovers != 0 || f.host.reloads != 0 {
				t.Fatal("refused plan mutated the host")
			}
		})
	}
	f := newFixture(t)
	if _, _, err := f.env.Plan(context.Background(), "00000000-0000-0000-0000-000000000009"); err == nil {
		t.Fatal("plan accepted another boot id flag")
	}
}

func TestApplyRefusals(t *testing.T) {
	type check func(*testing.T, *fixture)
	noMutation := func(t *testing.T, f *fixture) {
		if len(f.host.stops) != 0 || f.host.recovers != 0 {
			t.Fatal("refused apply mutated the host")
		}
	}
	noArchive := func(t *testing.T, f *fixture) {
		for _, a := range Anchors {
			if ok, _ := exists(f.env.path(a)); ok && a != Anchors[1] {
				t.Fatal("archive started", a)
			}
		}
		for _, s := range Allowlist() {
			if ok, _ := exists(f.env.path(s.Source)); !ok {
				t.Fatal("source moved despite refusal", s.Source)
			}
		}
	}
	cases := []struct {
		name   string
		mutate func(*fixture, *string)
		after  check
	}{
		{"wrong manifest sha", func(f *fixture, sha *string) { *sha = strings.Repeat("e", 64) }, noMutation},
		{"rebooted", func(f *fixture, _ *string) { f.host.id.BootID = "00000000-0000-0000-0000-000000000009" }, noMutation},
		{"helper replaced", func(f *fixture, _ *string) { f.host.helperProc.StartTicks = 1 }, noMutation},
		{"unrelated process appears", func(f *fixture, _ *string) {
			f.host.extra = append(f.host.extra, Process{PID: 22000, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{ServiceGID, ServiceGID, ServiceGID, ServiceGID}, Exe: "/usr/bin/python3"})
		}, noMutation},
		{"preserved report changed", func(f *fixture, _ *string) { f.file(ReportDir+"/service.log", "changed\n", 0o644) }, noMutation},
		{"unrelated lab path removed", func(f *fixture, _ *string) {
			os.Remove(f.env.path("/opt/agents-cloud-lab/delivery-e6c21ba-20261116"))
		}, noMutation},
		{"object store restarted", func(f *fixture, _ *string) {
			u := f.host.units[ObjectStoreUnit]
			u.MainPID = 2000
			f.host.units[ObjectStoreUnit] = u
		}, noMutation},
		{"manifest scope edited", func(f *fixture, sha *string) {
			var m Manifest
			if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
				f.t.Fatal(err)
			}
			m.Entries[7].Target = "/opt/elsewhere"
			os.Remove(f.env.path(StateDir + "/" + manifestName))
			if err := f.env.writeNew(StateDir+"/"+manifestName, m); err != nil {
				f.t.Fatal(err)
			}
			r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
			*sha = r.SHA256
		}, noMutation},
		{"drain verifier refuses", func(f *fixture, _ *string) { f.host.drainErr = errors.New("cgroup residue") }, func(t *testing.T, f *fixture) {
			if f.host.recovers != 0 || f.host.fwd != "prepared" {
				t.Fatal("network-recover ran despite drain refusal")
			}
			noArchive(t, f)
		}},
		{"late file in allowlisted tree", func(f *fixture, _ *string) { f.file(ManagedRun+"/runtime/late.json", "{}", 0o600) }, func(t *testing.T, f *fixture) {
			if f.host.recovers != 1 {
				t.Fatal("expected service steps before archive refusal")
			}
			noArchive(t, f)
		}},
		{"late archive target", func(f *fixture, _ *string) {
			f.dir(Anchors[1], 0o700)
			f.dir(Anchors[1]+"/work", 0o700)
		}, func(t *testing.T, f *fixture) { noArchive(t, f) }},
		{"source moved to another mount after plan", func(f *fixture, _ *string) { f.otherMount(ManagedRun) }, func(t *testing.T, f *fixture) {
			if f.host.recovers != 1 {
				t.Fatal("expected service steps before archive refusal")
			}
			noArchive(t, f)
		}},
		{"anchor holder made writable after plan", func(f *fixture, _ *string) { os.Chmod(f.env.path(DataRoot), 0o775) }, func(t *testing.T, f *fixture) { noArchive(t, f) }},
		{"helper stop coupled after plan", func(f *fixture, _ *string) {
			u := f.host.units[HelperUnit]
			u.Coupled = []string{"BoundBy:ssh.service"}
			f.host.units[HelperUnit] = u
		}, noMutation},
		{"network stop coupled after plan", func(f *fixture, _ *string) {
			u := f.host.units[NetworkUnit]
			u.Coupled = []string{"PropagatesStopTo:ssh.service"}
			f.host.units[NetworkUnit] = u
		}, func(t *testing.T, f *fixture) {
			if f.host.stops[NetworkUnit] != 0 {
				t.Fatal("network unit stopped despite unrelated stop coupling")
			}
			noArchive(t, f)
		}},
		{"manifest preserved set edited", func(f *fixture, sha *string) {
			var m Manifest
			if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
				f.t.Fatal(err)
			}
			delete(m.Preserved, BackupRoot)
			delete(m.Listings, "/opt")
			os.Remove(f.env.path(StateDir + "/" + manifestName))
			if err := f.env.writeNew(StateDir+"/"+manifestName, m); err != nil {
				f.t.Fatal(err)
			}
			r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
			*sha = r.SHA256
		}, noMutation},
		{"foreign anchor", func(f *fixture, _ *string) {
			f.dir(Anchors[3]+anchorCreatingFx, 0o700)
			f.file(Anchors[3]+anchorCreatingFx+"/"+anchorOwnerName, `{"manifest_sha256":"`+strings.Repeat("f", 64)+`","run_id":"other"}`, 0o600)
		}, func(t *testing.T, f *fixture) { noArchive(t, f) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.plan()
			c.mutate(f, &sha)
			_, err := f.env.Apply(context.Background(), sha)
			if err == nil {
				t.Fatal("apply accepted")
			}
			t.Log(err)
			c.after(t, f)
		})
	}
}

func TestInterruptedForwardingRollbackRequiresReview(t *testing.T) {
	f := newFixture(t)
	sha := f.plan()
	f.env.Fault = func(p string) error {
		if p == "forwarding:before-recover" {
			f.host.fwd = "interrupted"
			return errors.New("crash inside rollback")
		}
		return nil
	}
	if _, err := f.env.Apply(context.Background(), sha); err == nil {
		t.Fatal("expected interruption")
	}
	f.env.Fault = nil
	_, err := f.env.Apply(context.Background(), sha)
	if err == nil || !strings.Contains(err.Error(), "coordinator review") || f.host.recovers != 0 {
		t.Fatal("interrupted rollback was not refused", err)
	}
}

func TestAllowlistIsExactAndPrinted(t *testing.T) {
	var b strings.Builder
	PrintAllowlist(&b)
	out := b.String()
	seen := map[string]bool{}
	for _, s := range Allowlist() {
		if seen[s.Source] || seen[s.Target] {
			t.Fatal("duplicate allowlist path", s.Source)
		}
		seen[s.Source], seen[s.Target] = true, true
		if !strings.Contains(out, s.Source+" -> "+s.Target) {
			t.Fatal("allowlist output missing", s.Source)
		}
		anchored := false
		for _, a := range Anchors {
			if filepath.Dir(s.Target) == a {
				anchored = true
			}
		}
		if !anchored {
			t.Fatal("target outside anchors", s.Target)
		}
		for _, keep := range []string{ReportDir, BackupRoot, Stage} {
			if under(s.Source, keep) || under(keep, s.Source) {
				t.Fatal("allowlist overlaps preserved path", s.Source)
			}
		}
	}
	for _, want := range []string{BootID, VMCTL + " node network-recover --config " + NetworkConfig, fmt.Sprint(HelperPID), RetainedSchema, "no SQL"} {
		if !strings.Contains(out, want) {
			t.Fatal("allowlist output missing", want)
		}
	}
}

func TestRenameNoReplaceKeepsInodeAndRefusesTarget(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "a"), filepath.Join(d, "b")
	os.WriteFile(src, []byte("x"), 0o600)
	os.WriteFile(dst, []byte("y"), 0o600)
	if err := renameNoReplace(src, dst); err == nil {
		t.Fatal("rename replaced an existing target")
	}
	s1, _ := os.Stat(src)
	os.Remove(dst)
	if err := renameNoReplace(src, dst); err != nil {
		t.Fatal(err)
	}
	s2, _ := os.Stat(dst)
	if s1.Sys().(*syscall.Stat_t).Ino != s2.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("inode not preserved")
	}
}

func TestApplyToleratesHelperPIDReuseAfterStop(t *testing.T) {
	f := newFixture(t)
	sha := f.plan()
	f.env.Fault = func(p string) error {
		if p == "helper-stop:after-stop" {
			f.host.extra = append(f.host.extra, Process{PID: HelperPID, PPID: 1, UIDs: []uint32{1000, 1000, 1000, 1000}, GIDs: []uint32{1000, 1000, 1000, 1000}, StartTicks: HelperStartTicks + 99, Exe: "/usr/bin/sleep", Cgroup: "/user.slice/user-1000.slice"})
		}
		return nil
	}
	r, err := f.env.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal("unrelated reuse of the helper PID blocked apply:", err)
	}
	f.assertComplete(r)
}

func TestApplyRefusesSurvivingHelperIdentity(t *testing.T) {
	f := newFixture(t)
	sha := f.plan()
	f.env.Fault = func(p string) error {
		if p == "helper-stop:after-stop" {
			f.host.extra = append(f.host.extra, Process{PID: HelperPID, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, StartTicks: HelperStartTicks, Exe: "/usr/bin/sleep", Cgroup: "/init.scope"})
		}
		return nil
	}
	if _, err := f.env.Apply(context.Background(), sha); err == nil {
		t.Fatal("helper start identity survived the stop but apply continued")
	}
	if f.host.recovers != 0 {
		t.Fatal("forwarding rolled back while the helper identity remained")
	}
}

func TestPlanReportsServiceOwnedPreservedFiles(t *testing.T) {
	f := newFixture(t)
	f.chown(ReportDir+"/service.log", ServiceUID, ServiceGID)
	_, m, err := f.env.Plan(context.Background(), BootID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range m.OrphanedOwnership {
		if p == ReportDir+"/service.log" {
			found = true
		}
	}
	if !found {
		t.Fatal("service-owned preserved file not reported", m.OrphanedOwnership)
	}
}

func TestMountIDIsStableWithinOneMount(t *testing.T) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "a"), 0o700)
	os.Symlink("/proc", filepath.Join(d, "l"))
	a, err1 := mountID(d)
	b, err2 := mountID(filepath.Join(d, "a"))
	c, err3 := mountID(filepath.Join(d, "l"))
	p, err4 := mountID("/proc/self")
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || a == 0 || a != b || a != c {
		t.Fatal("mount identity", a, b, c, err1, err2, err3)
	}
	if p == a {
		t.Fatal("procfs reported the same mount identity as the temporary directory")
	}
}

// TestFixtureLinkRefusals proves only the three exact root-owned busybox
// applet links inside the managed run are accepted, each for its own reason.
func TestFixtureLinkRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*fixture)
		reason string
	}{
		{"wrong target", func(f *fixture) {
			os.Remove(f.env.path(ManagedRun + "/tree/bin/sh"))
			os.Symlink("/bin/bash", f.env.path(ManagedRun+"/tree/bin/sh"))
		}, "refusing fixture symlink " + ManagedRun + "/tree/bin/sh"},
		{"non-root owner", func(f *fixture) {
			f.chown(ManagedRun+"/tree/bin/mount", ServiceUID, ServiceGID)
		}, "refusing fixture symlink " + ManagedRun + "/tree/bin/mount: want root:root"},
		{"non-root group", func(f *fixture) {
			f.chown(ManagedRun+"/tree/bin/mount", 0, ServiceGID)
		}, "refusing fixture symlink " + ManagedRun + "/tree/bin/mount: want root:root"},
		{"absolute busybox target", func(f *fixture) {
			os.Remove(f.env.path(ManagedRun + "/tree/bin/sh"))
			os.Symlink("/bin/busybox", f.env.path(ManagedRun+"/tree/bin/sh"))
		}, "refusing fixture symlink " + ManagedRun + "/tree/bin/sh"},
		{"busybox itself a link", func(f *fixture) {
			os.Remove(f.env.path(ManagedRun + "/tree/bin/busybox"))
			os.Symlink("/bin/busybox", f.env.path(ManagedRun+"/tree/bin/busybox"))
		}, "refusing symlink " + ManagedRun + "/tree/bin/busybox"},
		{"applet name at another depth", func(f *fixture) {
			f.dir(ManagedRun+"/tree/usr/bin", 0o755)
			os.Symlink("busybox", f.env.path(ManagedRun+"/tree/usr/bin/sh"))
		}, "refusing symlink " + ManagedRun + "/tree/usr/bin/sh"},
		{"extra link in fixture tree", func(f *fixture) {
			os.Symlink("busybox", f.env.path(ManagedRun+"/tree/bin/cat"))
		}, "refusing symlink " + ManagedRun + "/tree/bin/cat"},
		{"same name outside managed run", func(f *fixture) {
			f.dir(WorkDir+"/tree/bin", 0o755)
			os.Symlink("busybox", f.env.path(WorkDir+"/tree/bin/sh"))
		}, "refusing symlink " + WorkDir + "/tree/bin/sh"},
		{"applet replaced by directory link", func(f *fixture) {
			os.Remove(f.env.path(ManagedRun + "/tree/bin/sleep"))
			os.Symlink("../", f.env.path(ManagedRun+"/tree/bin/sleep"))
		}, "refusing fixture symlink " + ManagedRun + "/tree/bin/sleep"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.mutate(f)
			_, _, err := f.env.Plan(context.Background(), BootID)
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Fatalf("want refusal containing %q, got %v", c.reason, err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("manifest written on refusal")
			}
			if len(f.host.stops) != 0 || f.host.recovers != 0 || f.host.reloads != 0 {
				t.Fatal("refused plan mutated the host")
			}
		})
	}
}

// TestFixtureLinksRecordedAndReverified proves the plan records each fixture
// link's target, apply refuses a link that drifted after plan, and the
// archived links are re-verified (never followed) after the move.
func TestFixtureLinksRecordedAndReverified(t *testing.T) {
	entry := func(t *testing.T, m *Manifest) Inventory {
		for _, en := range m.Entries {
			if en.Source == ManagedRun {
				return en.Inventory
			}
		}
		t.Fatal("managed run entry missing")
		return nil
	}
	t.Run("plan records target", func(t *testing.T) {
		f := newFixture(t)
		_, m, err := f.env.Plan(context.Background(), BootID)
		if err != nil {
			t.Fatal(err)
		}
		inv := entry(t, m)
		for rel, target := range FixtureLinks {
			r := inv[rel]
			if r.Kind != "symlink" || r.Target != target || r.UID != 0 || r.GID != 0 || r.SHA256 != "" {
				t.Fatalf("%s recorded as %+v", rel, r)
			}
		}
	})
	t.Run("relinked after plan", func(t *testing.T) {
		f := newFixture(t)
		sha, _, err := f.env.Plan(context.Background(), BootID)
		if err != nil {
			t.Fatal(err)
		}
		// Create the replacement before the old link is freed so the new
		// link cannot reuse its inode number.
		p := f.env.path(ManagedRun + "/tree/bin/sleep")
		if err = os.Symlink("busybox", p+".new"); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
		_, err = f.env.Apply(context.Background(), sha)
		if err == nil || !strings.Contains(err.Error(), "installation path changed since plan: "+ManagedRun) {
			t.Fatalf("want drift refusal, got %v", err)
		}
		if ok, _ := exists(f.env.path(Anchors[3] + "/managed-run")); ok {
			t.Fatal("managed run archived despite drift")
		}
	})
	t.Run("archived links verified on replay", func(t *testing.T) {
		f := newFixture(t)
		sha, _, err := f.env.Plan(context.Background(), BootID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.env.Apply(context.Background(), sha); err != nil {
			t.Fatal(err)
		}
		archived := Anchors[3] + "/managed-run/tree/bin/"
		for rel, target := range FixtureLinks {
			got, err := os.Readlink(f.env.path(Anchors[3] + "/managed-run/" + rel))
			if err != nil || got != target {
				t.Fatalf("archived %s -> %q (%v)", rel, got, err)
			}
		}
		os.Remove(f.env.path(archived + "mount"))
		if err = os.Symlink("../", f.env.path(archived+"mount")); err != nil {
			t.Fatal(err)
		}
		_, err = f.env.Apply(context.Background(), sha)
		if err == nil || !strings.Contains(err.Error(), "refusing fixture symlink "+archived+"mount") {
			t.Fatalf("want archived link refusal, got %v", err)
		}
	})
}

// TestReadNamesRefusesDirectoryLink proves the inventory walk never lists a
// directory reached through a final symlink.
func TestReadNamesRefusesDirectoryLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/real", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readNames(dir + "/real"); err != nil {
		t.Fatal(err)
	}
	if names, err := readNames(dir + "/link"); err == nil {
		t.Fatalf("listed %v through a directory link", names)
	}
}

// TestInstallJournalSecretInputs proves the unhashed-secret exception is exact:
// only the named secret inputs may lack a hash, they must be unhashed and
// present, and any other unhashed journal entry refuses.
func TestInstallJournalSecretInputs(t *testing.T) {
	rewrite := func(f *fixture, edit func(files []map[string]any) []map[string]any) {
		var done map[string]any
		b, err := os.ReadFile(f.env.path(InstallJournal + "/complete.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &done); err != nil {
			t.Fatal(err)
		}
		var files []map[string]any
		for _, x := range done["files"].([]any) {
			files = append(files, x.(map[string]any))
		}
		done["files"] = edit(files)
		out, _ := json.Marshal(done)
		f.file(InstallJournal+"/complete.json", string(out), 0o600)
	}
	cases := []struct {
		name   string
		mutate func(*fixture)
		reason string
	}{
		{"ticket hashed in journal", func(f *fixture) {
			rewrite(f, func(fs []map[string]any) []map[string]any {
				for _, x := range fs {
					if x["path"] == ConfigRoot+"/ticket" {
						x["sha256"] = strings.Repeat("a", 64)
					}
				}
				return fs
			})
		}, "secret input unexpectedly hashed"},
		{"ticket missing", func(f *fixture) { os.Remove(f.env.path(ConfigRoot + "/ticket")) }, "secret input missing"},
		{"ticket replaced by a directory", func(f *fixture) {
			os.Remove(f.env.path(ConfigRoot + "/ticket"))
			if err := os.Mkdir(f.env.path(ConfigRoot+"/ticket"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "secret input missing from installation: " + ConfigRoot + "/ticket"},
		{"other file unhashed", func(f *fixture) {
			rewrite(f, func(fs []map[string]any) []map[string]any {
				for _, x := range fs {
					if x["path"] == ConfigRoot+"/node.json" {
						delete(x, "sha256")
					}
				}
				return fs
			})
		}, "installed file has no recorded sha256: " + ConfigRoot + "/node.json"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.mutate(f)
			_, _, err := f.env.Plan(context.Background(), BootID)
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Fatalf("want refusal containing %q, got %v", c.reason, err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("manifest written on refusal")
			}
		})
	}
}
