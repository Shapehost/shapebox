//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// A live pidfd and a live launch record must describe the same child.
// Cancellation observed before Stop must leave that child recoverable.
func TestCheckpointExitBoundary(t *testing.T) {
	same := func(v uint64) uint64 { return v }
	refuse := func(t *testing.T, s *persistentSession, ctx context.Context, want error) {
		t.Helper()
		got, err := s.CheckpointExit(ctx)
		if !errors.Is(err, want) || got != (checkpoint.RuntimeIdentity{}) {
			t.Errorf("exit result %+v, error %v, want no identity and %v", got, err, want)
		}
		if _, ok := s.checkpointSourceExit(); ok || s.checkpointExit != nil || s.forceSignalRequested || s.stopped || s.processExited {
			t.Fatal("refusal stopped the child or retained exit evidence")
		}
		if exited, err := pidfdExited(s.pidfd, nil); err != nil || exited {
			t.Fatal("child no longer live", exited, err)
		}
	}
	t.Run("other live child", func(t *testing.T) {
		s, _ := checkpointExitSessionFixture(t, same, "")
		other, id := checkpointExitSessionFixture(t, same, "")
		launch, err := readPersistentLaunched(s.p.Workspace, s.id)
		if err != nil {
			t.Fatal(err)
		}
		// Use the ordinary journal writers in a separate fixture directory.
		// Prepared identity, checksum and process start ticks all validate.
		launch.Process = ProcessIdentity{PID: id.PID, StartTicks: id.StartTicks}
		s.p.Workspace, _ = ownershipFixture(t)
		if err := writePersistentPrepared(s.p.Workspace, s.ownership); err != nil {
			t.Fatal(err)
		}
		if err := writePersistentLaunched(s.p.Workspace, s.ownership, launch); err != nil {
			t.Fatal(err)
		}
		refuse(t, s, context.Background(), ErrRecoveryRequired)
		if owner, identity, _ := s.observeSuspendResidueOwner(context.Background()); !owner.Unknown || identity != nil {
			t.Fatal("unbound live session cannot prove owner loss", owner, identity)
		}
		if exited, err := pidfdExited(other.pidfd, nil); err != nil || exited {
			t.Fatal("other child no longer live", exited, err)
		}
	})
	t.Run("incomplete cleanup", func(t *testing.T) {
		s, _ := checkpointExitSessionFixture(t, same, "1\n")
		got, err := s.CheckpointExit(context.Background())
		if !errors.Is(err, ErrRecoveryRequired) || got != (checkpoint.RuntimeIdentity{}) || !s.processExited || s.stopped || s.checkpointExit != nil {
			t.Fatal("incomplete cleanup must withhold identity after reap", got, err)
		}
	})
	t.Run("cancel during final probe", func(t *testing.T) {
		s, want := checkpointExitSessionFixture(t, same, "")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.pidfdPoll = func(p []unix.PollFd, timeout int) (int, error) {
			n, err := unix.Poll(p, timeout)
			cancel()
			return n, err
		}
		refuse(t, s, ctx, context.Canceled)
		s.pidfdPoll = nil
		if got, err := s.CheckpointExit(context.Background()); err != nil || got != want {
			t.Fatal("retry failed", got, err)
		}
		if proof, ok := s.checkpointSourceExit(); !ok || proof != want {
			t.Fatal("retry lost exact exit identity", proof, ok)
		}
	})
}
