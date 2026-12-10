//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTransitionGuardedChildProcess(t *testing.T) {
	if os.Getenv("SHAPEBOX_TRANSITION_GUARDED_CHILD") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestTransitionGuardedStopPreservesRecoveryResources(t *testing.T) {
	root := t.TempDir()
	identities := map[string]os.FileInfo{}
	paths := []string{"cgroup", "namespace", "disk", "prepared.json", "launched.json", "network-claim.json"}
	for _, path := range paths {
		if err := os.WriteFile(filepath.Join(root, path), []byte("retained"), 0600); err != nil {
			t.Fatal(err)
		}
		identities[path], _ = os.Stat(filepath.Join(root, path))
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
	command.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_GUARDED_CHILD=1")
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill() })
	fd, err := unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := &persistentSession{command: command, done: make(chan error, 1), pidfd: fd, jailfd: -1, cg: filepath.Join(root, "cgroup"), ns: filepath.Join(root, "namespace"), work: root, cgOwned: true, netCreated: true}
	if err = s.stopOwnedProcess(); err != nil {
		t.Fatal(err)
	}
	if !s.processExited || s.pidfd != -1 || s.stopped || !s.cgOwned || !s.netCreated {
		t.Fatal("process-only stop changed resource ownership")
	}
	if err = s.stopOwnedProcess(); err != nil {
		t.Fatal("process stop replay", err)
	}
	for _, path := range paths {
		current, statErr := os.Stat(filepath.Join(root, path))
		if statErr != nil || !os.SameFile(identities[path], current) {
			t.Fatal("resource identity changed", path, statErr)
		}
		raw, err := os.ReadFile(filepath.Join(root, path))
		if err != nil || string(raw) != "retained" {
			t.Fatal("recovery resource changed", path, err)
		}
	}
}

func TestTransitionGuardedRefusalNeverStartsChild(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, cancelled := range []bool{false, true} {
		command := exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
		ctx, cancel := context.WithCancel(context.Background())
		refused := errors.New("expired exact authority")
		hook := func(context.Context) error { return refused }
		if cancelled {
			cancel()
			hook = func(context.Context) error { return nil }
		}
		err := startGuardedPersistentCommand(ctx, command, hook)
		cancel()
		if err == nil || command.Process != nil {
			t.Fatal("refused hook started child", err)
		}
	}
}
