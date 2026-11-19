//go:build linux

package m3teardown

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

func TestRealHostAdaptersRefuseOutOfScope(t *testing.T) {
	h := linuxHost{}
	ctx := context.Background()
	procs, err := h.Processes()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := readProcess(os.Getpid())
	found := false
	for _, p := range procs {
		if p.PID == os.Getpid() {
			found = p.StartTicks == self.StartTicks && p.StartTicks > 0 && len(p.UIDs) == 4 && len(p.GIDs) == 4 && p.Exe != "" && len(p.Cmdline) > 0
		}
	}
	if !found {
		t.Fatal("own process identity not parsed")
	}
	if _, err = h.Unit(ctx, "cron.service"); err == nil {
		t.Fatal("unit outside scope accepted")
	}
	for _, c := range [][2]string{{"start", CPUnit}, {"restart", NodeUnit}, {"stop", SSHUnit}, {"stop", PostgresUnit}, {"stop", ObjectStoreUnit}, {"reload", CPUnit}, {"daemon-reload", HelperUnit}, {"disable", CPUnit}, {"reset-failed", SSHUnit}} {
		if err = h.Systemctl(ctx, c[0], c[1]); err == nil || err.Error() != "systemctl action outside teardown scope" {
			t.Fatalf("systemctl %v not refused before execution: %v", c, err)
		}
	}
	for _, c := range [][2]string{{"user", "root"}, {"group", "postgres"}, {"purge", CPUser}} {
		if err = h.RemoveAccount(ctx, c[0], c[1]); err == nil {
			t.Fatalf("account action %v accepted", c)
		}
	}
	for _, spec := range []AccountSpec{{Name: "root"}, cpAccount(ObjectStoreU, ObjectStoreU), {NodeUser, 61003, 61003, "", NoHome, NoLogin}} {
		if _, err = h.Account(ctx, spec); err == nil {
			t.Fatalf("account outside scope observed: %+v", spec)
		}
	}
	if err = h.DropDatabase(ctx, "cluster"); err == nil {
		t.Fatal("database action outside scope accepted")
	}
	if _, err = psql(ctx, "template1", "SELECT 1"); err == nil {
		t.Fatal("database outside scope accepted")
	}
	if _, err = h.DumpList(ctx, "/tmp/other.dump"); err == nil {
		t.Fatal("dump path outside scope accepted")
	}
	if _, err = h.SSHDEffective(ctx, "root,host=x", "127.0.0.1"); err == nil {
		t.Fatal("sshd match injection accepted")
	}
	if _, err = h.SSHDEffective(ctx, "root", "10.0.0.1"); err == nil {
		t.Fatal("sshd address outside scope accepted")
	}
	if _, _, err = h.CgroupResidue("/../etc"); err == nil {
		t.Fatal("unclean cgroup accepted")
	}
	if _, err = h.Listening(CPPort); err != nil {
		t.Fatal(err)
	}
}

func TestParseListening(t *testing.T) {
	table := "  sl  local_address rem_address   st\n   0: 0100007F:480B 00000000:0000 0A 00000000:00000000\n   1: 0100007F:1538 00000000:0000 01 00000000:00000000\n"
	if on, err := parseListening(table, 18443); err != nil || !on {
		t.Fatal("listener not found", err)
	}
	if on, _ := parseListening(table, 5432); on {
		t.Fatal("established socket counted as listener")
	}
	if _, err := parseListening("h\nbad\n", 1); err == nil {
		t.Fatal("invalid table accepted")
	}
}

func TestParseUnitShow(t *testing.T) {
	props := append(append([]string(nil), unitProps...), couplingProps...)
	out := "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=42\nFragmentPath=/etc/systemd/system/x.service\nDropInPaths=\nUnitFileState=enabled\nNeedDaemonReload=no\nRequiredBy=a.service b.service\n"
	u, err := parseUnitShow([]byte(out), props)
	if err != nil || u.MainPID != 42 || u.UnitFileState != "enabled" || u.ExecStop != "" || len(u.Coupled) != 2 {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err = parseUnitShow([]byte(out+"MainPID=1\n"), props); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err = parseUnitShow([]byte("LoadState=loaded\n"), props); err == nil {
		t.Fatal("incomplete accepted")
	}
}

// Exercises real useradd/userdel/groupdel for the three exact accounts and
// getent parsing. It mutates the account database, so it only runs inside the
// disposable test container.
func TestRealAccountRemoval(t *testing.T) {
	if os.Getenv("M3_TEARDOWN_CONTAINER") != "1" || os.Geteuid() != 0 {
		t.Skip("set M3_TEARDOWN_CONTAINER=1 inside the disposable container")
	}
	run := func(c ...string) {
		t.Helper()
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
	}
	run("groupadd", "--system", "--gid", "988", ForwardUser)
	run("useradd", "--system", "--uid", "999", "--gid", "988", "--home-dir", ForwardHome, "--no-create-home", "--shell", NoLogin, ForwardUser)
	run("groupadd", "--system", "--gid", "987", CPUser)
	run("useradd", "--system", "--uid", "987", "--gid", "987", "--comment", CPGecos, "--home-dir", NoHome, "--no-create-home", "--shell", NoLogin, CPUser)
	run("groupadd", "--system", "--gid", "61002", NodeUser)
	run("useradd", "--system", "--uid", "61002", "--gid", "61002", "--no-user-group", "--home-dir", NoHome, "--no-create-home", "--shell", NoLogin, NodeUser)
	h := linuxHost{}
	ctx := context.Background()
	for _, spec := range Accounts(cpAccount(987, 987)) {
		a, err := h.Account(ctx, spec)
		if err != nil || !equalAccount(a, expectedAccount(spec)) {
			t.Fatalf("real account %s not recognized: %+v %v", spec.Name, a, err)
		}
		if err = h.RemoveAccount(ctx, "user", spec.Name); err != nil {
			t.Fatal(err)
		}
		if a, err = h.Account(ctx, spec); err != nil || a.User != nil || len(a.UIDNames) != 0 {
			t.Fatal("user remains", a, err)
		}
		if a.Group != nil {
			if err = h.RemoveAccount(ctx, "group", spec.Name); err != nil {
				t.Fatal(err)
			}
		}
		if a, err = h.Account(ctx, spec); err != nil || !a.absent() {
			t.Fatalf("account %s not removed: %+v", spec.Name, a)
		}
	}
	names, err := h.PasswdNames(ctx)
	if err != nil || len(names) == 0 || names[0] == "" {
		t.Fatal("passwd names", names, err)
	}
}
