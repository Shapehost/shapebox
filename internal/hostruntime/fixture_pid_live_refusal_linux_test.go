//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Fixture PIDs sit above PID_MAX_LIMIT (fixture_pid_guard_test.go), so the
// fixtures always take the "recorded process is gone" path. These tests pin
// the other path deterministically for absence checks that had no live-PID
// test: a live process holding the recorded PID, whether this test binary or
// a child it started, stays a refusal.

// liveFixturePIDs returns this process's PID and the PID of a running child.
func liveFixturePIDs(t *testing.T) []int {
	t.Helper()
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	return []int{os.Getpid(), child.Process.Pid}
}

func TestTransitionSourceResourcesAbsentRefusesLiveRuntimePID(t *testing.T) {
	var c TransitionResumeCommand
	c.Manifest.Source.StartOperationID = "f1d0f1d0f1d0f1d0f1d0f1d0f1d0f1d0"
	c.Manifest.Source.NetworkMode = "isolated_no_nic"
	c.PriorOwnership.SourceExit = &checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{PID: 2000000100, StartTicks: 123}}
	// A UID no process in the test environment runs as.
	p := Profile{UID: 1999999999}
	if err := transitionSourceResourcesAbsent(context.Background(), p, c); err != nil {
		t.Fatal("exited source runtime refused", err)
	}
	for _, pid := range liveFixturePIDs(t) {
		c.PriorOwnership.SourceExit.Runtime.PID = pid
		if err := transitionSourceResourcesAbsent(context.Background(), p, c); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("live source runtime PID %d accepted: %v", pid, err)
		}
	}
}
