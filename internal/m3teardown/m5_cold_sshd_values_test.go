package m3teardown

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// TestRunSSHDIsRouteAccountsDirectory: r4 re-creates /run/sshd exactly as the
// W2″ install's route-account made it (m5_lab02_install.py: RUN_SSHD =
// Path('/run/sshd'), mkdir(RUN_SSHD, 0o755) as root, chown 0:0) and as
// Ubuntu 24.04's ssh.service's RuntimeDirectory=sshd with
// RuntimeDirectoryMode=0755 does; the installation's receipt recorded that
// route-account made it (SSHActive false).
func TestRunSSHDIsRouteAccountsDirectory(t *testing.T) {
	b, err := os.ReadFile("testdata/install-m5-20261127/m5_lab02_install.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RUN_SSHD = Path('/run/sshd')\n", "        mkdir(RUN_SSHD, 0o755)\n", "def mkdir(path, mode, uid=0, gid=0):\n"} {
		if !bytes.Contains(b, []byte(want)) {
			t.Fatalf("the install tool no longer has %q", want)
		}
	}
	if RunSSHD != "/run/sshd" || runSSHDMode != 0o755 || InstallM520261127.SSHActive {
		t.Fatalf("%s %o %v", RunSSHD, runSSHDMode, InstallM520261127.SSHActive)
	}
	if !runSSHDBound(runSSHDPresent) || !runSSHDBound(runSSHDRecreated) || runSSHDBound("") || runSSHDBound("absent") {
		t.Fatal("runSSHDBound")
	}
}

// TestEnsureRunSSHDOnlyPostReset: every shape without a cold form refuses
// before it reads anything (it would never run sshd on a boot without
// /run/sshd: each runs on its installation boot, where route-account made it
// or ssh.service runs).
func TestEnsureRunSSHDOnlyPostReset(t *testing.T) {
	for _, in := range []*Installation{InstallM520261204, InstallM520261130, InstallM520261127, InstallM5W3ppAbandon, InstallM5W5Abandon, InstallM5W3cAbandon} {
		useInstall(t, in)
		e := &Env{Root: t.TempDir()}
		if _, err := e.ensureRunSSHD(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "only in the post-reset shape") {
			t.Fatalf("%s: got %v", in.Name, err)
		}
		if err := e.runSSHDAtApply(context.Background(), &Manifest{M5: &M5Manifest{}}, "", runSSHDBefore); err != nil {
			t.Fatalf("%s: apply without a cold binding: %v", in.Name, err)
		}
		if got, err := e.runSSHDRecreatedBy(&Manifest{M5: &M5Manifest{}}, ""); err != nil || got != nil {
			t.Fatalf("%s: %v %v", in.Name, got, err)
		}
	}
}

// TestSSHReloadCold: after the fragment's removal the post-reset shape reloads
// a running ssh.service, leaves a stopped one stopped, and refuses any other
// state.
func TestSSHReloadCold(t *testing.T) {
	for state, want := range map[string]bool{"active/running": true, "inactive/dead": false} {
		a, s, _ := strings.Cut(state, "/")
		if got, err := sshReloadCold(UnitState{ActiveState: a, SubState: s}); err != nil || got != want {
			t.Fatalf("%s: %v %v", state, got, err)
		}
	}
	for _, state := range []string{"failed/failed", "activating/start", "deactivating/stop-sigterm", "active/exited", "inactive/failed", "reloading/reload", "/"} {
		a, s, _ := strings.Cut(state, "/")
		if _, err := sshReloadCold(UnitState{ActiveState: a, SubState: s}); err == nil || !strings.Contains(err.Error(), "neither active/running") {
			t.Fatalf("%s: got %v", state, err)
		}
	}
}

// TestAllowlistNamesRunSSHD: the post-reset shape's allowlist names the
// /run/sshd rule and the reload rule; the other shapes keep theirs.
func TestAllowlistNamesRunSSHD(t *testing.T) {
	useLossAccepted(t)
	var b bytes.Buffer
	PrintAllowlist(&b)
	for _, want := range []string{
		"reload ssh.service only if active/running, none if inactive/dead (it never ran on this boot), any other state refuses",
		"post-reset: before every sshd -t/-T (plan's check, 10-archive-00 before and after the move) /run/sshd is the root:root 0755 directory, or, absent with ssh.service loaded and inactive/dead, made so",
		"left in place: /run/sshd (tmpfs privilege-separation directory adopted by ssh.service (RuntimeDirectory))",
	} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("allowlist lacks %q", want)
		}
	}
	useInstall(t, InstallM5W3ppAbandon)
	b.Reset()
	PrintAllowlist(&b)
	if !strings.Contains(b.String(), "reload ssh.service only if active\n") || strings.Contains(b.String(), "post-reset: before every sshd") {
		t.Fatal("the pre-reset shape's allowlist changed")
	}
}
