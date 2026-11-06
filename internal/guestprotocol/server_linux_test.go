//go:build linux

package guestprotocol

import (
	"os"
	"testing"
	"time"
)

func testExec(argv ...string) *ExecRequest {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	return &ExecRequest{Argv: argv, UID: &uid, GID: &gid, Env: []string{}, Cwd: "/", TimeoutMS: 2000, MaxOutputBytes: 128}
}
func TestExecRequiresExplicitIdentity(t *testing.T) {
	r := testExec("/bin/true")
	r.UID = nil
	if Handle(Request{Version: 1, ID: "x", Op: "exec", Exec: r}).Error != "invalid_exec" {
		t.Fatal("accepted missing uid")
	}
}
func TestExecBoundsAndNoShellInterpolation(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("credential-switch test requires root lab")
	}
	r := testExec("/bin/echo", "$(id)")
	out := Handle(Request{Version: 1, ID: "x", Op: "exec", Exec: r})
	if out.Error != "" || string(out.Exec.Stdout) != "$(id)\n" {
		t.Fatalf("unexpected result %+v", out)
	}
	r = testExec("/bin/sh", "-c", "while :; do printf 0123456789; done")
	r.TimeoutMS = 100
	start := time.Now()
	out = Handle(Request{Version: 1, ID: "x", Op: "exec", Exec: r})
	if out.Error != "" {
		t.Fatal(out.Error)
	}
	if !out.Exec.TimedOut || !out.Exec.Truncated || len(out.Exec.Stdout)+len(out.Exec.Stderr) > 128 || time.Since(start) > 2*time.Second {
		t.Fatalf("unbounded exec: %+v", out.Exec)
	}
}
func TestInvalidEnvironment(t *testing.T) {
	r := testExec("/bin/true")
	r.Env = []string{"A=1", "A=2"}
	if validateExec(r) == nil {
		t.Fatal("duplicate environment accepted")
	}
}

func TestExecDropsIdentityAndDoesNotInheritEnvironment(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("credential-switch test requires root lab")
	}
	t.Setenv("AGENTS_CLOUD_TEST_SECRET", "must-not-inherit")
	uid, gid := uint32(65534), uint32(65534)
	r := testExec("/bin/sh", "-c", "id -u; id -g; id -G; printf '%s' \"${AGENTS_CLOUD_TEST_SECRET-unset}\"")
	r.UID = &uid
	r.GID = &gid
	r.Env = []string{"PATH=/usr/bin:/bin"}
	out := Handle(Request{Version: 1, ID: "identity", Op: "exec", Exec: r})
	if out.Error != "" || out.Exec.ExitCode != 0 || string(out.Exec.Stdout) != "65534\n65534\n65534\nunset" {
		t.Fatalf("identity/environment failure: %+v", out)
	}
}
func TestCombinedOutputBudget(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("credential-switch test requires root lab")
	}
	r := testExec("/bin/sh", "-c", "printf 1234567890; printf abcdefghij >&2")
	r.MaxOutputBytes = 12
	out := Handle(Request{Version: 1, ID: "output", Op: "exec", Exec: r})
	if out.Error != "" || !out.Exec.Truncated || len(out.Exec.Stdout)+len(out.Exec.Stderr) != 12 {
		t.Fatalf("combined output not bounded: %+v", out)
	}
}
