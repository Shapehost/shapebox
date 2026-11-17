//go:build linux

package d03teardown

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

func TestRealHostReadOnlyAdapters(t *testing.T) {
	h := linuxHost{}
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
	if sha, err := h.ExeSHA256(os.Getpid()); err != nil || len(sha) != 64 {
		t.Fatal("exe hash unavailable", err)
	}
	mounts, err := h.Mounts()
	if err != nil || len(mounts) == 0 {
		t.Fatal("mount inventory unavailable", err)
	}
	if _, err = h.Unit(context.Background(), "ssh.service"); err == nil {
		t.Fatal("unit outside scope accepted")
	}
	for _, c := range [][2]string{{"start", HelperUnit}, {"stop", NodeUnit}, {"stop", "ssh.service"}, {"reset-failed", NetworkUnit}, {"daemon-reload", HelperUnit}} {
		if err = h.Systemctl(context.Background(), c[0], c[1]); err == nil || err.Error() != "systemctl action outside teardown scope" {
			t.Fatalf("systemctl %v not refused before execution: %v", c, err)
		}
	}
	if err = h.RemoveAccount(context.Background(), "root"); err == nil {
		t.Fatal("account action outside scope accepted")
	}
	if _, _, err = h.CgroupResidue("/../etc"); err == nil {
		t.Fatal("unclean cgroup accepted")
	}
}

// Exercises real useradd/userdel/groupdel and getent parsing. It mutates the
// account database, so it only runs inside the disposable test container.
func TestRealAccountRemoval(t *testing.T) {
	if os.Getenv("D03_TEARDOWN_CONTAINER") != "1" || os.Geteuid() != 0 {
		t.Skip("set D03_TEARDOWN_CONTAINER=1 inside the disposable container")
	}
	for _, c := range [][]string{
		{"groupadd", "--gid", "61002", ServiceName},
		{"useradd", "--uid", "61002", "--gid", "61002", "--no-create-home", "--home-dir", ServiceHome, "--shell", ServiceShell, ServiceName},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
	}
	h := linuxHost{}
	a, err := h.Account(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !equalAccount(a, expectedAccount()) {
		t.Fatalf("real account not recognized: %+v", a)
	}
	if err = h.RemoveAccount(context.Background(), "user"); err != nil {
		t.Fatal(err)
	}
	if a, err = h.Account(context.Background()); err != nil || a.User != nil || len(a.UIDNames) != 0 {
		t.Fatal("user remains", a, err)
	}
	if a.Group != nil {
		if err = h.RemoveAccount(context.Background(), "group"); err != nil {
			t.Fatal(err)
		}
	}
	if a, err = h.Account(context.Background()); err != nil || !a.absent() {
		t.Fatal("account remains", a, err)
	}
}
