//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// This opt-in disposable process exercises the real compiled method boundary.
// It never creates a VMM, namespace, service or network claim. The controller
// arms its pinned debugger before creating arm.json, then verifies detach by
// observing done.json and the test's successful exit.
func TestCheckpointGateDisposableDebuggerBoundary(t *testing.T) {
	dir := os.Getenv("AGENTS_CLOUD_GATE_SMOKE_DIR")
	if dir == "" {
		t.Skip("explicit disposable debugger fixture required")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || os.Geteuid() != 0 {
		t.Fatal("unsafe debugger fixture directory")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		t.Fatal("foreign debugger fixture directory")
	}
	if err = writeExclusive(dir, "ready.json", map[string]int{"pid": os.Getpid()}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		arm, e := os.Lstat(filepath.Join(dir, "arm.json"))
		if e == nil {
			owner, ok := arm.Sys().(*syscall.Stat_t)
			if !arm.Mode().IsRegular() || arm.Mode().Perm() != 0600 || !ok || owner.Uid != 0 || owner.Nlink != 1 {
				t.Fatal("unsafe debugger arm marker")
			}
			break
		}
		if !os.IsNotExist(e) || time.Now().After(deadline) {
			t.Fatal("debugger was not armed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	session := &persistentSession{}
	err = session.activateCheckpointNetwork(context.Background(), guestprotocol.Response{}, checkpoint.Manifest{})
	if !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("empty disposable session unexpectedly activated")
	}
	if err = writeExclusive(dir, "done.json", map[string]bool{"resumed": true, "no_runtime_created": true}); err != nil {
		t.Fatal(err)
	}
	// Keep this disposable process alive while the controller verifies that the
	// debugger detached and the original process is no longer trace-stopped.
	deadline = time.Now().Add(10 * time.Second)
	for {
		if _, e := os.Lstat(filepath.Join(dir, "exit.json")); e == nil {
			break
		} else if !os.IsNotExist(e) || time.Now().After(deadline) {
			t.Fatal("controller did not verify detachment")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
