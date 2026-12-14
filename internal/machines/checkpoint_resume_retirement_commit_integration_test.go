//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointResumeRetirementCommitConfirmation(t *testing.T) {
	for _, path := range []string{"authorize", "refuse"} {
		t.Run(path, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
			cp, err := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
				t.Fatal(err)
			}
			identity := current.CheckpointResume.ResumeIdentity()
			expected := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
			pin := strings.Repeat("e", 64)
			before := retirementHolds(ctx, t, db, current.MachineID, cp.ID)
			initial := auditCount(t, ctx, db)
			admit := func(store *Store) (CheckpointOperation, bool, error) {
				return store.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin)
			}
			for _, commit := range []bool{false, true, true} {
				got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
				if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
					t.Errorf("commit=%v retirement replay=%v err=%v", commit, replay, err)
				}
				var count int
				err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, cp.ID).Scan(&count)
				if err != nil || count > 1 || (count == 1) != commit || auditCount(t, ctx, db) != initial+count {
					t.Fatal("retirement admission", count, err)
				}
			}
			got, replay, err := admit(s)
			if err != nil || !replay || got.ResumeRetirementCommand == nil {
				t.Fatal("admission retry", err)
			}
			cmd := got.ResumeRetirementCommand
			var stored hostruntime.CheckpointResumeRetirementPreparationRequest
			for _, commit := range []bool{false, true, true} {
				req, grant, err := unconfirmedRelease(t, ctx, s, commit).PrepareCheckpointResumeRetirement(ctx, cert, cp.ID, cmd.SHA256())
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(req).IsZero() || !reflect.ValueOf(grant).IsZero() {
					t.Errorf("commit=%v preparation: %v", commit, err)
				}
				var raw []byte
				err = db.QueryRowContext(ctx, `SELECT preparation_request FROM checkpoint_resume_retirements WHERE operation_id=$1`, cmd.OperationID).Scan(&raw)
				if err != nil || (len(raw) > 0) != commit {
					t.Fatal("stored preparation", err)
				}
				if commit {
					var next hostruntime.CheckpointResumeRetirementPreparationRequest
					if json.Unmarshal(raw, &next) != nil || (stored.Version != 0 && stored.SHA256() != next.SHA256()) {
						t.Fatal("request changed")
					}
					stored = next
				}
			}
			q, grant, err := s.PrepareCheckpointResumeRetirement(ctx, cert, cp.ID, cmd.SHA256())
			if err != nil || q.SHA256() != stored.SHA256() {
				t.Fatal("preparation retry", err)
			}
			verify := func(g executiongrant.Grant, scope, hash string) {
				t.Helper()
				if err := executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, scope, hash, cp.NodeID, current.NodeGeneration, cmd.OperationID, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			verify(grant, executiongrant.CheckpointResumeRetirementPrepareScope, q.SHA256())
			if path == "refuse" {
				refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: q.Command, RequestSHA256: q.SHA256(), Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: q.IssuedAt.Add(time.Millisecond)}
				settled := snapshotCommitSequence(t, ctx, s, func(store *Store) (CheckpointOperation, bool, error) {
					return store.RefuseCheckpointResumeRetirement(ctx, cert, refusal)
				}, func(committed bool) {
					var state, status string
					var revision int
					err := db.QueryRowContext(ctx, `SELECT c.state,o.status,o.revision FROM machine_checkpoints c JOIN operations o ON o.id=$2 WHERE c.id=$1`, cp.ID, cmd.OperationID).Scan(&state, &status, &revision)
					want, op, rev := "resume_retiring", "pending", 0
					if committed {
						want, op, rev = "resuming", "failed", 1
					}
					if err != nil || state != want || status != op || revision != rev {
						t.Fatal("settlement", state, status, revision, err)
					}
				})
				if settled.ResumeRetirementRefusal == nil || settled.ResumeRetirementRefusal.SHA256() != refusal.SHA256() {
					t.Fatal("refusal changed")
				}
			} else {
				prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: cmd.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
				execution := hostruntime.CheckpointResumeRetirementExecution{Command: q.Command, Preparation: prep}
				for _, commit := range []bool{false, true, true} {
					grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointResumeRetirement(ctx, cert, execution)
					if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(grant).IsZero() {
						t.Errorf("commit=%v execution: %v", commit, err)
					}
					var count int
					err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_retirement_executions WHERE retirement_operation_id=$1`, cmd.OperationID).Scan(&count)
					if err != nil || count > 1 || (count == 1) != commit {
						t.Fatal("execution count", count, err)
					}
				}
				grant, err := s.AuthorizeCheckpointResumeRetirement(ctx, cert, execution)
				if err != nil {
					t.Fatal(err)
				}
				verify(grant, executiongrant.CheckpointResumeRetirementScope, execution.SHA256())
			}
			if retirementHolds(ctx, t, db, current.MachineID, cp.ID) != before || auditCount(t, ctx, db) != initial+1 {
				t.Fatal("retirement changed holds or repeated audit")
			}
		})
	}
}
