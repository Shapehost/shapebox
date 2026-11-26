//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// The session reads its own leaf's memory.events, combines it with the
// reaped status, reports each new class once and keeps failing closed.
func TestPersistentSessionClassifiesVMMExit(t *testing.T) {
	leaf := t.TempDir()
	write := func(oom, kill int) {
		if e := os.WriteFile(filepath.Join(leaf, "memory.events"), []byte(fmt.Sprintf(kernelMemoryEvents, oom, kill)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	var reports []VMMExitReport
	SetVMMExitReporter(func(r VMMExitReport) { reports = append(reports, r) })
	defer SetVMMExitReporter(nil)
	s := &persistentSession{id: "0123456789abcdef0123456789abcdef", cg: leaf}
	if e := s.vmmExitError(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("missing events did not fail closed", e)
	} else if class, _ := VMMExitClassOf(e); class != VMMExitUnknown {
		t.Fatal("missing events and status not unknown", class)
	}
	write(1, 1)
	if class := s.vmmExit(); class != VMMExitOOMOwnLimit {
		t.Fatal("own-limit OOM not classified", class)
	}
	if class := s.vmmExit(); class != VMMExitOOMOwnLimit || len(reports) != 2 {
		t.Fatal("unchanged class reported again", reports)
	}
	if !reports[1].Events || reports[1].OOM != 1 || reports[1].OOMKill != 1 {
		t.Fatal("counters not reported", reports[1])
	}
	write(0, 1)
	if class := s.vmmExit(); class != VMMExitOOMAncestor {
		t.Fatal("ancestor OOM not classified", class)
	}
	// A reaped SIGKILL without OOM evidence is a plain signal; a helper stop
	// request turns it into requested_stop.
	write(0, 0)
	cmd := exec.Command("/bin/sh", "-c", "kill -KILL $$")
	if e := cmd.Run(); e == nil {
		t.Fatal("killed shell reported success")
	}
	s.command = cmd
	if class := s.vmmExit(); class != VMMExitSignaled {
		t.Fatal("signal not classified", class)
	}
	s.forceSignalRequested = true
	if class := s.vmmExit(); class != VMMExitRequested {
		t.Fatal("helper stop not classified", class)
	}
	s.forceSignalRequested, s.exitRequested = false, true
	if class := s.vmmExit(); class != VMMExitRequested {
		t.Fatal("guest shutdown request not classified", class)
	}
	s.exitRequested = false
	exited := exec.Command("/bin/sh", "-c", "exit 3")
	_ = exited.Run()
	s.command = exited
	if class := s.vmmExit(); class != VMMExitExited {
		t.Fatal("status exit not classified", class)
	}
	write(2, 1)
	if class := s.vmmExit(); class != VMMExitOOMOwnLimit {
		t.Fatal("OOM evidence lost after reap", class)
	}
}

// Inspect answers an exited owner (readable pidfd) with the typed class,
// still as ErrRecoveryRequired, before touching the API socket.
func TestPersistentSessionInspectClassifiesExitedOwner(t *testing.T) {
	leaf := t.TempDir()
	if e := os.WriteFile(filepath.Join(leaf, "memory.events"), []byte(fmt.Sprintf(kernelMemoryEvents, 1, 1)), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	pidfd, e := unix.PidfdOpen(cmd.Process.Pid, 0)
	if e != nil {
		_ = cmd.Wait()
		t.Skip("pidfd_open unavailable", e)
	}
	defer unix.Close(pidfd)
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	s := &persistentSession{id: "0123456789abcdef0123456789abcdef", cg: leaf, pidfd: pidfd, jailfd: -1}
	_, e = s.Inspect(context.Background())
	if !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("exited owner did not fail closed", e)
	}
	if class, ok := VMMExitClassOf(e); !ok || class != VMMExitOOMOwnLimit {
		t.Fatal("exited owner not classified", class, ok)
	}
}

// Stop classifies an owner that was already reaped from its leaf's
// counters before the leaf is removed (review on PR #701: dropping that
// call went unnoticed).
func TestPersistentStopClassifiesReapedOwner(t *testing.T) {
	leaf := t.TempDir()
	if e := os.WriteFile(filepath.Join(leaf, "memory.events"), []byte(fmt.Sprintf(kernelMemoryEvents, 0, 1)), 0600); e != nil {
		t.Fatal(e)
	}
	var reports []VMMExitReport
	SetVMMExitReporter(func(r VMMExitReport) { reports = append(reports, r) })
	defer SetVMMExitReporter(nil)
	cmd := exec.Command("/bin/sh", "-c", "kill -KILL $$")
	_ = cmd.Run()
	s := &persistentSession{id: "0123456789abcdef0123456789abcdef", cg: leaf, pidfd: -1, jailfd: -1, command: cmd, done: make(chan error), processExited: true}
	if e := s.stopOwnedProcess(); e != nil {
		t.Fatal(e)
	}
	if len(reports) != 1 || reports[0].Class != VMMExitOOMAncestor || !reports[0].Events || reports[0].OOMKill != 1 {
		t.Fatal("reaped owner not classified on stop", reports)
	}
}
