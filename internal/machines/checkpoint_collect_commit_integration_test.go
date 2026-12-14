//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointCollectCommitConfirmation(t *testing.T) {
	for _, state := range []string{"running", "suspended"} {
		t.Run(state, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			first, receipt := collectionResumeAttempt(t, s, ctx, cert, start, "first", nil)
			if _, _, err := s.CompleteResume(ctx, cert, receipt); err != nil {
				t.Fatal(err)
			}
			current, successor := collectionResumeAttempt(t, s, ctx, cert, first, "second", &receipt, state == "suspended")
			if state == "running" {
				if _, _, err := s.CompleteResume(ctx, cert, successor); err != nil {
					t.Fatal(err)
				}
			}
			target := receipt.Command.Manifest.CheckpointID
			initial := auditCount(t, ctx, db)
			var operation string
			check := func(committed bool) {
				t.Helper()
				var id, phase string
				var held, operations int
				var unchanged bool
				err := db.QueryRowContext(ctx, `SELECT COALESCE(c.collect_operation_id,''),c.state,
 (SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL),
 (SELECT count(*) FROM operations WHERE project_id=$2 AND action='machine.checkpoint.collect'),
 m.desired_state=$3 AND m.observed_state=$3 AND m.current_operation_id=$4
 FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id WHERE c.id=$1`, target, execProject, state, current.OperationID).Scan(&id, &phase, &held, &operations, &unchanged)
				want, count := "running", 0
				if committed {
					want, count = "collecting", 1
				}
				if err != nil || !unchanged || held != 2 || operations != count || phase != want || (id != "") != committed || (operation != "" && id != operation) || auditCount(t, ctx, db) != initial+count {
					t.Fatalf("committed=%v operation=%q phase=%q held=%d count=%d unchanged=%v err=%v", committed, id, phase, held, operations, unchanged, err)
				}
				operation = id
			}
			check(false)
			for _, commit := range []bool{false, true, true} {
				got, replay, err := unconfirmedRelease(t, ctx, s, commit).CollectCheckpoint(ctx, "operator", execProject, target, "collect")
				if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
					t.Errorf("commit=%v result=%v replay=%v err=%v", commit, got.CollectCommand != nil, replay, err)
				}
				check(commit)
			}
			got, replay, err := s.CollectCheckpoint(ctx, "operator", execProject, target, "collect")
			if err != nil || !replay || got.CollectCommand == nil || got.CollectCommand.OperationID != operation {
				t.Fatal("collection retry", err)
			}
			cmd := got.CollectCommand
			for _, commit := range []bool{false, true} {
				grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointCollect(ctx, cert, target, cmd.SHA256())
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
					t.Errorf("commit=%v unconfirmed collection grant: %v", commit, err)
				}
			}
			grant, err := s.AuthorizeCheckpointCollect(ctx, cert, target, cmd.SHA256())
			if err != nil {
				t.Fatal(err)
			}
			if err = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, executiongrant.CheckpointCollectScope, cmd.SHA256(), cmd.NodeID, cmd.NodeGenerationSHA256, operation, time.Now()); err != nil {
				t.Fatal(err)
			}
			check(true)
		})
	}
}
