//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Ordinary stopped-disk starts are different from explicit recovery of a
// failed checkpoint. Exercise both sides of the first checkpoint boundary
// with synthetic runtime observations and real admission transactions.
func TestCheckpointAfterStoppedDiskRestarts(t *testing.T) {
	for _, starts := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("starts_%d", starts), func(t *testing.T) {
			s, db, ctx, cert, first, _ := execStoreFixture(t)
			current := first
			stop := func(key string) {
				t.Helper()
				r, _, err := s.Stop(ctx, "operator", execProject, current.MachineID, key)
				if err != nil {
					t.Fatal("stop", err)
				}
				var raw []byte
				if err = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY received_at DESC LIMIT 1`, current.OperationID).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var observation RuntimeObservation
				if err = json.Unmarshal(raw, &observation); err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC()
				observation.Status.State = "stopped"
				observation.Status.StoppedAt = &now
				observation.Status.Evidence.CleanupVerified = true
				observation.ReportKey = fmt.Sprintf("%032x", current.Generation+100)
				observation.ObservedAt = now
				if _, _, err = s.ObserveRuntime(ctx, cert, observation); err != nil {
					t.Fatal("stopped observation", err)
				}
				done, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: r.OperationID, CommandSHA256: current.SHA256(), Status: observation.Status})
				if err != nil || !done.ComputeReleased {
					t.Fatal("complete stop", err)
				}
			}
			boot := runtimeReport(first, "running", true).Status.GuestBootID
			for i := 1; i <= starts; i++ {
				stop(fmt.Sprintf("before-start-%d", i))
				m, replay, err := s.Start(ctx, "operator", execProject, current.MachineID, fmt.Sprintf("start-%d", i))
				if err != nil || replay {
					t.Fatal("start", err)
				}
				next, err := s.NextCommand(ctx, cert)
				if err != nil || next == nil || next.OperationID != m.CurrentOperationID || next.PreviousOperationID != current.OperationID || next.PreviousCommandSHA256 != current.SHA256() || next.Generation != current.Generation+1 || next.DiskOwnerOperationID != first.OperationID || next.ColdOrigin != nil {
					t.Fatal("ordinary start binding", err)
				}
				if _, err = s.AckCommand(ctx, cert, next.OperationID, next.SHA256()); err != nil {
					t.Fatal(err)
				}
				if _, err = s.AuthorizeStart(ctx, cert, next.OperationID, next.SHA256()); err != nil {
					t.Fatal(err)
				}
				report := runtimeReport(*next, "running", true)
				report.Status.StartedAt = time.Now().UTC()
				report.Status.GuestBootID = fmt.Sprintf("01234567-89ab-cdef-0123-%012x", i)
				boot = report.Status.GuestBootID
				report.Status.Evidence.GuestBootID = boot
				report.ObservedAt = report.Status.StartedAt
				if _, _, err = s.ObserveRuntime(ctx, cert, report); err != nil {
					t.Fatal("start observation", err)
				}
				current = *next
			}
			for _, key := range []string{"warm-one", "warm-two"} {
				resumed := warmCleanupCycle(t, s, ctx, cert, current, key)
				source := resumed.CheckpointResume.Manifest.Source
				if source.GuestBootID != boot || source.StartOperationID != current.OperationID || source.StartCommandSHA256 != current.SHA256() || source.DiskOwnerOperationID != first.OperationID || resumed.DiskOwnerOperationID != first.OperationID || resumed.ColdOrigin != nil || resumed.Generation != current.Generation+1 {
					t.Fatal("checkpoint changed ordinary disk ancestry")
				}
				current = resumed
			}
			stop("after-checkpoints")
			if _, _, err := s.Start(ctx, "operator", execProject, current.MachineID, "held-start"); !errors.Is(err, ErrConflict) {
				t.Fatal("ordinary restart with retained checkpoints", err)
			}
			var allocated, held int
			if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE project_id=$1 AND action='machine.start'),(SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$2 AND r.released_at IS NULL)`, execProject, current.MachineID).Scan(&allocated, &held); err != nil || allocated != starts || held != 2 {
				t.Fatal("refusal changed ownership", allocated, held, err)
			}
			cleanup, _, err := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "cleanup")
			if err != nil || cleanup.CleanupCommand == nil {
				t.Fatal("cleanup", err)
			}
			q := *cleanup.CleanupCommand
			if q.DiskOwnerOperationID != first.OperationID || q.StartOperationID != current.OperationID || q.Cold != nil || len(q.Checkpoints) != 2 {
				t.Fatal("cleanup ownership")
			}
			now := time.Now().UTC()
			receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: q, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: q.StartOperationID, CommandSHA256: q.StartCommandSHA256, DeleteOperationID: q.OperationID, ProfileSHA256: q.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
			if _, _, err = s.CompleteCheckpointCleanup(ctx, cert, receipt); err != nil {
				t.Fatal("complete cleanup", err)
			}
			checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, q.OperationID)
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, current.MachineID).Scan(&held); err != nil || held != 0 {
				t.Fatal("checkpoint holds after final cleanup", held, err)
			}
		})
	}
}
