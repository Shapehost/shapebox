//go:build linux

package m3teardown

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

var errInterrupted = errors.New("simulated interruption")

func (f *fixture) apply(sha string) (*Receipt, error) {
	return f.env.Apply(context.Background(), sha)
}

// assertTornDown checks the full post-state against the reviewed choices.
func (f *fixture) assertTornDown(r *Receipt, db string) {
	t := f.t
	t.Helper()
	for _, en := range Allowlist() {
		if ok, _ := exists(f.env.path(en.Source)); ok {
			t.Fatalf("installation path remains: %s", en.Source)
		}
		if ok, _ := exists(f.env.path(en.Target)); !ok && !en.Optional {
			t.Fatalf("archive target missing: %s", en.Target)
		}
	}
	for _, a := range Anchors {
		r, _, err := f.env.stat(a)
		if err != nil || r.Kind != "dir" || r.Mode != 0o700 || r.UID != 0 {
			t.Fatalf("anchor %s not root 0700: %+v %v", a, r, err)
		}
	}
	for _, u := range installUnits {
		if s := f.host.units[u]; s.LoadState != "not-found" || s.ActiveState != "inactive" {
			t.Fatalf("unit %s remains: %+v", u, s)
		}
	}
	for _, a := range Accounts(f.cp) {
		if !f.host.accounts[a.Name].absent() {
			t.Fatalf("account %s remains", a.Name)
		}
	}
	if f.host.listening || f.host.fwd != "rolled_back" || f.host.recovers != 1 {
		t.Fatalf("listener %v forwarding %s recovers %d", f.host.listening, f.host.fwd, f.host.recovers)
	}
	if (db == DatabaseKeep) != f.host.catalog.DatabaseExists || (db == DatabaseKeep) != f.host.catalog.RoleExists {
		t.Fatalf("database presence %+v for %s", f.host.catalog, db)
	}
	dump, _, err := f.env.stat(StateDir + "/" + dumpName)
	if err != nil || dump.Mode != 0o400 || r.DatabaseDump.SHA256 != digest([]byte(f.host.dumpBody)) || r.DatabaseDump.Tables != len(f.host.tables) {
		t.Fatalf("database dump %+v %+v %v", dump, r.DatabaseDump, err)
	}
	if ok, _ := exists(f.env.path(RunSSHD)); ok {
		t.Fatal("fixture never created /run/sshd")
	}
	if !r.ServicesAbsent || !r.InstallPathsAbsent || !r.ForwardingRemoved || !r.ListenerAbsent || !r.SSHDOthersUnchanged || r.RuntimeAcceptance || r.Database != db {
		t.Fatalf("receipt flags %+v", r)
	}
	if !reflect.DeepEqual(r.AccountsRemoved, []string{ForwardUser, CPUser, NodeUser}) {
		t.Fatalf("accounts removed %v", r.AccountsRemoved)
	}
	if f.host.units[ObjectStoreUnit].MainPID != storePID || f.host.units[PostgresUnit].MainPID != pgPID {
		t.Fatal("unrelated units touched")
	}
	if ok, _ := exists(f.env.path("/etc/ssh/sshd_config.d/50-cloud-init.conf")); !ok {
		t.Fatal("unrelated sshd fragment touched")
	}
}

func TestPlanApplyKeepRevoked(t *testing.T) {
	f := newFixture(t)
	inode := f.ino(CPPriv + "/execution.key")
	sha, m, err := f.plan(RevocationRevoked, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Database != DatabaseKeep || m.Revocation != RevocationRevoked || m.Decision != nil || m.Journal.Lines != 57 || m.Journal.TicketSource != f.ticket {
		t.Fatalf("manifest bindings %+v", m)
	}
	if !reflect.DeepEqual(m.InstallSecretInputs, []string{ConfigRoot + "/ticket"}) || len(m.OrphanedOwnership) != 0 {
		t.Fatalf("plan lists %v %v", m.InstallSecretInputs, m.OrphanedOwnership)
	}
	if f.host.stops[CPUnit]+f.host.stops[NodeUnit]+f.host.recovers != 0 || len(f.host.drops) != 0 {
		t.Fatal("plan mutated the host")
	}
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
	// ssh.service is reloaded after the fragment leaves exactly when it is
	// active (19 November), never while inactive (18 November).
	if want := selected.SSHActive; r.SSHDReloaded != want || (f.host.sshReloads == 1) != want || !r.NodeRevoked {
		t.Fatal("ssh reload differs from the ssh.service state, or revocation not recorded")
	}
	if r.Installation != ArchiveID || r.CPAccount != f.cp || m.CPAccount != f.cp || m.RelayProjectPercent != selected.RelayProjectPercent {
		t.Fatalf("installation bindings %s %+v %+v %d", r.Installation, r.CPAccount, m.CPAccount, m.RelayProjectPercent)
	}
	if got := f.ino(Anchors[0] + "/control-plane-configuration/private/execution.key"); got != inode {
		t.Fatal("archive did not preserve the inode")
	}
	if len(f.host.drops) != 0 {
		t.Fatal("keep issued a drop")
	}
	// Idempotent replay.
	again, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	again.RunningServicesAdded, r.RunningServicesAdded = nil, nil
	if !reflect.DeepEqual(canonical(again), canonical(r)) || f.host.recovers != 1 || f.host.stops[CPUnit] != 1 {
		t.Fatal("replay was not idempotent")
	}
	if _, _, err = f.plan(RevocationRevoked, ""); err == nil {
		t.Fatal("second plan accepted on a one-run tool")
	}
}

func TestPlanApplyDropNotReached(t *testing.T) {
	f := newFixture(t)
	f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
	f.host.units[SSHUnit] = UnitState{LoadState: "loaded", ActiveState: "active", SubState: "running", MainPID: 700}
	f.decision(ReservedNodeID)
	sha, m, err := f.plan(RevocationNotReached, DatabaseDrop)
	if err != nil {
		t.Fatal(err)
	}
	if m.Decision == nil || m.Preserved[DecisionFile] == nil {
		t.Fatal("decision not bound")
	}
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseDrop)
	if !reflect.DeepEqual(f.host.drops, []string{"database", "role"}) || r.NodeRevoked || r.Decision == nil || !r.SSHDReloaded || f.host.sshReloads != 1 {
		t.Fatalf("drop %v revoked %v reloaded %v", f.host.drops, r.NodeRevoked, r.SSHDReloaded)
	}
	if ok, _ := exists(f.env.path(DecisionFile)); !ok {
		t.Fatal("decision record not preserved")
	}
}

func TestRevokedNodeInAutoRestart(t *testing.T) {
	f := newFixture(t)
	f.host.Systemctl(context.Background(), "stop", NodeUnit)
	f.host.stops = map[string]int{}
	u := f.host.units[NodeUnit]
	u.ActiveState, u.SubState = "activating", "auto-restart"
	f.host.units[NodeUnit] = u
	sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
	if f.host.stops[NodeUnit] != 1 {
		t.Fatal("restart cycle not stopped")
	}
}

func TestApplyResumesAfterInterruption(t *testing.T) {
	points := []struct{ point, db string }{
		{stepNodeStop + ":before-stop", DatabaseKeep},
		{stepNodeStop + ":after-stop", DatabaseKeep},
		{stepHelperStop + ":after-stop", DatabaseKeep},
		{"forwarding:before-recover", DatabaseKeep},
		{"forwarding:after-recover", DatabaseKeep},
		{stepCPStop + ":after-stop", DatabaseKeep},
		{"dump:after-write", DatabaseKeep},
		{"dump:after-chmod", DatabaseDrop},
		{"database:after-drop-database", DatabaseDrop},
		{"anchor:before-rename:" + Anchors[0], DatabaseKeep},
		{"archive:before-rename:" + SSHDFragment, DatabaseKeep},
		{"archive:after-rename:" + SSHDFragment, DatabaseKeep},
		{"archive:after-rename:" + CPEtc, DatabaseKeep},
		{"archive:before-rename:" + InstallState, DatabaseKeep},
		{"account:after-userdel:" + NodeUser, DatabaseKeep},
		{"account:after-userdel:" + CPUser, DatabaseDrop},
	}
	for _, p := range points {
		t.Run(p.point, func(t *testing.T) {
			f := newFixture(t)
			sha := f.mustPlan(RevocationRevoked, p.db)
			fired := false
			f.env.Fault = func(at string) error {
				if at == p.point && !fired {
					fired = true
					return errInterrupted
				}
				return nil
			}
			if _, err := f.apply(sha); !errors.Is(err, errInterrupted) {
				t.Fatalf("interruption not reached: %v", err)
			}
			r, err := f.apply(sha)
			if err != nil {
				t.Fatalf("resume: %v", err)
			}
			f.assertTornDown(r, p.db)
		})
	}
}

func TestPlanRefusals(t *testing.T) {
	type mut func(f *fixture)
	cases := map[string]mut{
		"wrong host":          func(f *fixture) { f.host.id.Hostname = "other" },
		"wrong uuid":          func(f *fixture) { f.host.id.ProductUUID = ParentQuarantinedVMUUID },
		"other boot":          func(f *fixture) { f.host.id.BootID = "11111111-0f6c-4926-9782-064907e41b68" },
		"machine not deleted": func(f *fixture) { f.host.cp.MachinesNotDeleted = 1 },
		"machine hold":        func(f *fixture) { f.host.cp.MachineHolds = 1 },
		"checkpoint hold":     func(f *fixture) { f.host.cp.CheckpointHolds = 1 },
		"open checkpoint":     func(f *fixture) { f.host.cp.CheckpointsOpen = 1 },
		"snapshot hold":       func(f *fixture) { f.host.cp.SnapshotHolds = 1 },
		"publication hold":    func(f *fixture) { f.host.cp.PublicationHolds = 1 },
		"transfer reference":  func(f *fixture) { f.host.cp.TransferReferences = 1 },
		"node not revoked":    func(f *fixture) { f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false },
		"second node": func(f *fixture) {
			f.host.cp.Nodes = append(f.host.cp.Nodes, NodeRow{"b" + ReservedNodeID[1:], NodePool, "Revoked", true})
		},
		"schema missing":                 func(f *fixture) { f.host.cp.SchemaMigrationsComplete = false },
		"database owner":                 func(f *fixture) { f.host.catalog.DatabaseOwner = "postgres" },
		"role privileged":                func(f *fixture) { f.host.catalog.RolePrivileged = true },
		"role owns another db":           func(f *fixture) { f.host.catalog.RoleDatabases = []string{DatabaseName, "ac_m3_000000000000"} },
		"role membership":                func(f *fixture) { f.host.catalog.RoleMembership = []string{"pg_read_all_data"} },
		"decision present while revoked": func(f *fixture) { f.decision(ReservedNodeID) },
		"journal extra line": func(f *fixture) {
			f.writeJournal(append(ExpectedJournal(), JournalLine{Command: "cp-start", Kind: "file", Target: CPPriv + "/bootstrap.token"}))
		},
		"journal changed target": func(f *fixture) {
			j := ExpectedJournal()
			j[12].Target = "/opt/agents-cloud/bin/other"
			f.writeJournal(j)
		},
		"journal prefix differs": func(f *fixture) { setPin(f.t, &JournalPrefix, "00000000") },
		"journal shorter":        func(f *fixture) { f.writeJournal(ExpectedJournal()[:56]) },
		"receipt prefix differs": func(f *fixture) { setReceiptPrefix(f.t, "cp-start", "00000000") },
		"receipt account": func(f *fixture) {
			f.receipts["cp-prepare"]["account"] = map[string]any{"name": CPUser, "uid": 61003, "gid": 61003}
			f.writeReceipt("cp-prepare")
		},
		"receipt missing": func(f *fixture) {
			os.Remove(f.env.path(InstallState + "/node-start.json"))
			os.Remove(f.env.path(InstallState + "/cp-start.json"))
		},
		"ticket source remains": func(f *fixture) { f.file(f.ticket, "ticket", 0o600) },
		"unexpected private file": func(f *fixture) {
			f.file(CPPriv+"/extra.pem", "x", 0o600)
			f.chown(CPPriv+"/extra.pem", int(f.cp.UID), int(f.cp.GID))
		},
		"config content changed": func(f *fixture) {
			f.file(CPConfig, `{"listen":"0.0.0.0:18443"}`, 0o640)
			f.chown(CPConfig, 0, int(f.cp.GID))
		},
		"private key mode": func(f *fixture) { os.Chmod(f.env.path(CPPriv+"/server-key.pem"), 0o640) },
		"fragment changed": func(f *fixture) { f.file(SSHDFragment, FragmentText+"    PermitOpen any\n", 0o644) },
		"authorized key differs": func(f *fixture) {
			f.file(ToolDir+"/m3-forward.pub", "ssh-ed25519 "+strings.Repeat("A", 68)+"\n", 0o666)
		},
		"tool directory extra": func(f *fixture) { f.file(ToolDir+"/notes.txt", "x", 0o600) },
		"tool hash": func(f *fixture) {
			os.Chmod(f.env.path(ToolDir+"/m3_lab02_install.py"), 0o600)
			f.file(ToolDir+"/m3_lab02_install.py", "other", 0o400)
		},
		"service plan differs": func(f *fixture) { f.file(InputEtc+"/service-plan.json", `{"plan":2}`, 0o600) },
		"symlink in input":     func(f *fixture) { os.Symlink("/etc/shadow", f.env.path(InputEtc+"/link")) },
		"hardlink in config": func(f *fixture) {
			os.Link(f.env.path(ConfigRoot+"/node.json"), f.env.path(ConfigRoot+"/node.json.bak"))
		},
		"fifo in workspace": func(f *fixture) { syscall.Mkfifo(f.env.path(RuntimeRoot+"/workspace/fleet/pipe"), 0o600) },
		"foreign owner workspace": func(f *fixture) {
			f.file(RuntimeRoot+"/workspace/fleet/x", "x", 0o600)
			f.chown(RuntimeRoot+"/workspace/fleet/x", 1000, 1000)
		},
		"setuid in release": func(f *fixture) {
			f.file(ReleaseRoot+"/releases/x", "x", 0o755)
			syscall.Chmod(f.env.path(ReleaseRoot+"/releases/x"), 0o4755)
		},
		"node enabled": func(f *fixture) {
			u := f.host.units[NodeUnit]
			u.UnitFileState = "enabled"
			f.host.units[NodeUnit] = u
		},
		"node wants link": func(f *fixture) { os.Symlink(UnitDir+"/"+NodeUnit, f.env.path(WantsDir+"/"+NodeUnit)) },
		"cp drop-in":      func(f *fixture) { f.dir(UnitDir+"/"+CPUnit+".d", 0o755) },
		"shadow unit":     func(f *fixture) { f.file("/run/systemd/system/"+HelperUnit, "x", 0o644) },
		"cp not running":  func(f *fixture) { f.host.Systemctl(context.Background(), "stop", CPUnit) },
		"cp cmdline": func(f *fixture) {
			p := f.host.procs[cpPID]
			p.Cmdline = append([]string(nil), p.Cmdline[:3]...)
			f.host.procs[cpPID] = p
		},
		"cp exe hash": func(f *fixture) { f.host.exeSHA[cpPID] = strings.Repeat("0", 64) },
		"cp stop coupled": func(f *fixture) {
			u := f.host.units[CPUnit]
			u.Coupled = []string{"RequiredBy:other.service"}
			f.host.units[CPUnit] = u
		},
		"helper child": func(f *fixture) {
			f.host.extra = []Process{{PID: 5000, PPID: helperPID, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{61002, 61002, 61002, 61002}, Exe: "/usr/bin/true", Cgroup: "/system.slice/" + HelperUnit + "/child"}}
		},
		"vmm process": func(f *fixture) {
			f.host.extra = []Process{{PID: 5001, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/firecracker"}}
		},
		"forward session": func(f *fixture) {
			f.host.extra = []Process{{PID: 5002, PPID: 1, UIDs: []uint32{999, 999, 999, 999}, GIDs: []uint32{988, 988, 988, 988}, Exe: "/usr/sbin/sshd", Cgroup: "/user.slice/user-999.slice/session-4.scope"}}
		},
		"path reference": func(f *fixture) {
			f.host.extra = []Process{{PID: 5003, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/bin/cat", Cmdline: []string{"cat", InputEtc + "/ticket"}}}
		},
		"forward runtime": func(f *fixture) { f.dir("/run/user/999", 0o700) },
		"firewall":        func(f *fixture) { f.host.fw.NftablesLines = 3 },
		"namespace":       func(f *fixture) { f.host.netns = []string{"ac-1"} },
		"mount":           func(f *fixture) { f.host.mounts = []string{NodeState + "/x"} },
		"not prepared":    func(f *fixture) { f.host.fwd = "rolled_back" },
		"workspace busy":  func(f *fixture) { f.host.wsErr = errors.New("busy") },
		"install drift":   func(f *fixture) { f.file(ConfigRoot+"/node.json", `{"node":false}`, 0o600) },
		"network journal": func(f *fixture) { f.file(NetworkJournal+"/"+BootID+"/rollback.json", "{}", 0o600) },
		"mount target":    func(f *fixture) { f.file(MountTarget+"/x", "x", 0o600) },
		"account shell": func(f *fixture) {
			a := f.host.accounts[ForwardUser]
			a.User.Shell = "/bin/bash"
			f.host.accounts[ForwardUser] = a
		},
		"account member": func(f *fixture) {
			a := f.host.accounts[CPUser]
			a.MemberOf = []string{"docker"}
			f.host.accounts[CPUser] = a
		},
		"subordinate ids": func(f *fixture) {
			a := f.host.accounts[NodeUser]
			a.SubIDs = []string{"subuid:agents-cloud:100000:65536"}
			f.host.accounts[NodeUser] = a
		},
		"uid shared": func(f *fixture) {
			a := f.host.accounts[CPUser]
			a.UIDNames = []string{CPUser, "other"}
			f.host.accounts[CPUser] = a
		},
		"mail spool":       func(f *fixture) { f.file("/var/mail/"+CPUser, "", 0o600) },
		"nonexistent home": func(f *fixture) { f.dir(NoHome, 0o755) },
		"anchor exists":    func(f *fixture) { f.dir(Anchors[1], 0o700) },
		"creating anchor":  func(f *fixture) { f.dir(Anchors[3]+anchorCreating, 0o700) },
		"postgres down":    func(f *fixture) { f.host.units[PostgresUnit] = UnitState{LoadState: "loaded", ActiveState: "inactive"} },
		"sshd invalid":     func(f *fixture) { f.host.sshdErr = errors.New("bad config") },
		"stage writable":   func(f *fixture) { os.Chmod(f.env.path(Stage), 0o755) },
		"parent writable":  func(f *fixture) { os.Chmod(f.env.path("/var/lib"), 0o777) },
		"missing required": func(f *fixture) { os.RemoveAll(f.env.path(CADir)) },
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			m(f)
			_, _, err := f.plan(RevocationRevoked, "")
			if err == nil {
				t.Fatal("plan accepted")
			}
			t.Log(err)
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("refused plan wrote a manifest")
			}
		})
	}
	t.Run("not-reached without decision", func(t *testing.T) {
		f := newFixture(t)
		f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
		if _, _, err := f.plan(RevocationNotReached, ""); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("not-reached but revoked", func(t *testing.T) {
		f := newFixture(t)
		f.decision(ReservedNodeID)
		if _, _, err := f.plan(RevocationNotReached, ""); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("decision for another node", func(t *testing.T) {
		f := newFixture(t)
		f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
		f.decision(strings.Repeat("0", 32))
		if _, _, err := f.plan(RevocationNotReached, ""); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("decision unprotected", func(t *testing.T) {
		f := newFixture(t)
		f.host.cp.Nodes[0].State, f.host.cp.Nodes[0].Revoked = "Validating", false
		f.decision(ReservedNodeID)
		os.Chmod(f.env.path(DecisionFile), 0o644)
		if _, _, err := f.plan(RevocationNotReached, ""); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("bad flags", func(t *testing.T) {
		f := newFixture(t)
		for _, o := range []PlanOptions{{BootID: "x", Revocation: RevocationRevoked}, {BootID: BootID, Revocation: "maybe"}, {BootID: BootID, Revocation: RevocationRevoked, Database: "truncate"}} {
			if _, _, err := f.env.Plan(context.Background(), o); err == nil {
				t.Fatalf("accepted %+v", o)
			}
		}
	})
}

// nothingChanged asserts a refused apply moved nothing and dropped nothing.
func (f *fixture) nothingMoved() {
	f.t.Helper()
	for _, en := range Allowlist() {
		if ok, _ := exists(f.env.path(en.Source)); !ok && !en.Optional {
			f.t.Fatalf("source moved: %s", en.Source)
		}
	}
	if len(f.host.drops) != 0 {
		f.t.Fatal("database dropped")
	}
	for _, a := range Accounts(f.cp) {
		if f.host.accounts[a.Name].User == nil {
			f.t.Fatal("account removed")
		}
	}
}

func TestApplyRefusals(t *testing.T) {
	type mut func(f *fixture, sha string) string
	cases := map[string]struct {
		m         mut
		noStops   bool
		noRecover bool
	}{
		"manifest sha": {func(f *fixture, sha string) string { return strings.Repeat("0", 64) }, true, true},
		"manifest allowlist edited": {func(f *fixture, sha string) string {
			var m Manifest
			f.env.readPrivate(StateDir+"/"+manifestName, &m)
			m.Entries[3].Target = "/tmp/elsewhere"
			os.Remove(f.env.path(StateDir + "/" + manifestName))
			f.env.writeNew(StateDir+"/"+manifestName, &m)
			r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
			return r.SHA256
		}, true, true},
		"manifest database choice edited": {func(f *fixture, sha string) string {
			var m Manifest
			f.env.readPrivate(StateDir+"/"+manifestName, &m)
			m.Database = "truncate"
			os.Remove(f.env.path(StateDir + "/" + manifestName))
			f.env.writeNew(StateDir+"/"+manifestName, &m)
			r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
			return r.SHA256
		}, true, true},
		"new machine":   {func(f *fixture, sha string) string { f.host.cp.Machines++; return sha }, true, true},
		"hold appeared": {func(f *fixture, sha string) string { f.host.cp.SnapshotHolds = 1; return sha }, true, true},
		"reboot": {func(f *fixture, sha string) string {
			f.host.id.BootID = "22222222-0f6c-4926-9782-064907e41b68"
			return sha
		}, true, true},
		"cp replaced": {func(f *fixture, sha string) string { f.host.exeSHA[cpPID] = strings.Repeat("1", 64); return sha }, true, true},
		"store restarted": {func(f *fixture, sha string) string {
			u := f.host.units[ObjectStoreUnit]
			u.MainPID = 1200
			f.host.units[ObjectStoreUnit] = u
			return sha
		}, true, true},
		"unrelated path": {func(f *fixture, sha string) string { f.dir("/opt/new-app", 0o755); return sha }, true, true},
		"drain refused":  {func(f *fixture, sha string) string { f.host.drainErr = errors.New("runtime remains"); return sha }, false, true},
		"late drift":     {func(f *fixture, sha string) string { f.file(CPEtc+"/server-ca.pem", "rotated", 0o644); return sha }, true, true},
		"drift after stops": {func(f *fixture, sha string) string {
			f.env.Fault = func(at string) error {
				if at == stepCPStop+":after-stop" {
					f.env.Fault = nil
					f.file(InputEtc+"/node.json", `{"changed":true}`, 0o600)
				}
				return nil
			}
			return sha
		}, false, false},
		"dump toc short":  {func(f *fixture, sha string) string { f.host.listDrop = 1; return sha }, false, false},
		"dump not custom": {func(f *fixture, sha string) string { f.host.dumpBody = "-- plain SQL"; return sha }, false, false},
		"db connection":   {func(f *fixture, sha string) string { f.host.catalog.Connections = 1; return sha }, false, false},
		"interrupted rollback": {func(f *fixture, sha string) string {
			f.env.Fault = func(at string) error {
				if at == "forwarding:before-recover" {
					f.env.Fault = nil
					f.host.fwd = "interrupted"
					return errInterrupted
				}
				return nil
			}
			return sha
		}, false, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.mustPlan(RevocationRevoked, DatabaseDrop)
			sha = c.m(f, sha)
			_, err := f.apply(sha)
			if name == "interrupted rollback" {
				if !errors.Is(err, errInterrupted) {
					t.Fatalf("interruption not reached: %v", err)
				}
				_, err = f.apply(sha)
			}
			if err == nil {
				t.Fatal("apply accepted")
			}
			t.Log(err)
			f.nothingMoved()
			if c.noStops && len(f.host.stops) != 0 {
				t.Fatalf("services stopped before refusal: %v", f.host.stops)
			}
			if c.noRecover && f.host.recovers != 0 {
				t.Fatal("network-recover ran")
			}
		})
	}
}

// TestControlPlaneRecheckedAfterStops: the control plane keeps serving
// through the node, helper and forwarding steps, so typed state that changes
// after 00-workload-recheck must refuse once every service has stopped,
// before the dump, any drop and any move.
func TestControlPlaneRecheckedAfterStops(t *testing.T) {
	changes := map[string]func(h *fakeHost){
		"machine created": func(h *fakeHost) { h.cp.Machines++; h.cp.MachinesNotDeleted++ },
		"hold created":    func(h *fakeHost) { h.cp.MachineHolds = 1 },
		"node changed":    func(h *fakeHost) { h.cp.Nodes[0].Revoked = false; h.cp.Nodes[0].State = "Validating" },
		"deleted machine": func(h *fakeHost) { h.cp.Machines++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.mustPlan(RevocationRevoked, DatabaseDrop)
			f.env.Fault = func(at string) error {
				if at == stepNodeStop+":after-stop" {
					change(f.host)
				}
				return nil
			}
			_, err := f.apply(sha)
			if err == nil || !strings.HasPrefix(err.Error(), stepSettled+":") {
				t.Fatalf("change after the workload recheck not refused at %s: %v", stepSettled, err)
			}
			f.nothingMoved()
			if f.host.stops[CPUnit] != 1 {
				t.Fatal("refusal did not happen after the control-plane stop")
			}
			for _, n := range []string{dumpName, dumpPartialName} {
				if ok, _ := exists(f.env.path(StateDir + "/" + n)); ok {
					t.Fatalf("database dumped despite the change: %s", n)
				}
			}
			// Resume keeps refusing.
			f.env.Fault = nil
			if _, err = f.apply(sha); err == nil {
				t.Fatal("resume accepted the changed control-plane state")
			}
			f.nothingMoved()
		})
	}
}

func TestSSHDDriftRefusesAfterFragmentOnly(t *testing.T) {
	f := newFixture(t)
	sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
	f.host.sshdDrift = true
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "effective sshd settings") {
		t.Fatalf("drift not refused: %v", err)
	}
	if ok, _ := exists(f.env.path(Anchors[0] + "/sshd-fragment.conf")); !ok {
		t.Fatal("fragment not archived")
	}
	for _, en := range Allowlist()[1:] {
		if ok, _ := exists(f.env.path(en.Source)); !ok && !en.Optional {
			t.Fatalf("later entry moved after refusal: %s", en.Source)
		}
	}
	// Resume keeps refusing: the recorded comparison still differs.
	if _, err := f.apply(sha); err == nil {
		t.Fatal("resume accepted a changed comparison")
	}
}

func TestDumpIsBoundAfterCompletion(t *testing.T) {
	f := newFixture(t)
	sha := f.mustPlan(RevocationRevoked, DatabaseKeep)
	f.env.Fault = func(at string) error {
		if strings.HasPrefix(at, "anchor:before-rename:") {
			return errInterrupted
		}
		return nil
	}
	if _, err := f.apply(sha); !errors.Is(err, errInterrupted) {
		t.Fatal(err)
	}
	f.env.Fault = nil
	p := f.env.path(StateDir + "/" + dumpName)
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("PGDMP tampered"), 0o600)
	os.Chmod(p, 0o400)
	if _, err := f.apply(sha); err == nil {
		t.Fatal("tampered dump accepted")
	}
}

func TestManifestIsPrivate(t *testing.T) {
	f := newFixture(t)
	f.mustPlan(RevocationRevoked, DatabaseKeep)
	r, _, err := f.env.stat(StateDir + "/" + manifestName)
	if err != nil || r.Mode != 0o600 || r.UID != 0 {
		t.Fatalf("manifest %+v %v", r, err)
	}
	raw, _ := os.ReadFile(f.env.path(StateDir + "/" + manifestName))
	if strings.Contains(string(raw), "ticket secret") || strings.Contains(string(raw), "postgres://secret") {
		t.Fatal("manifest holds secret bytes")
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m["entries"] == nil {
		t.Fatal("manifest unreadable")
	}
}
