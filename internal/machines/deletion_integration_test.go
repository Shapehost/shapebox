//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"reflect"
	"strings"
	"testing"
	"time"
)

func deletionFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, RuntimeObservation) {
	t.Helper()
	s, db, ctx, cert, c := observationFixture(t)
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s.signer, e = executiongrant.NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	report := runtimeReport(c, "stopped", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, c, report
}
func deleteReceipt(c Command, d Deletion, prior RuntimeObservation) hostruntime.DeleteReceipt {
	return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.OperationID, DeleteOperationID: d.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: prior.Status.ProfileSHA256, DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
}
func TestDeletionAuthorizationReceiptAndRelease(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	for _, actor := range []string{"viewer", "foreign"} {
		if _, _, e := s.Delete(ctx, actor, "project", c.MachineID, "delete-key"); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, e)
		}
	}
	d, replayed, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil || replayed {
		t.Fatal(d, e)
	}
	again, replayed, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete-key")
	if e != nil || !replayed || !reflect.DeepEqual(d, again) {
		t.Fatal("delete replay changed", e)
	}
	if _, _, e = s.Delete(ctx, "operator", "project", c.MachineID, "another-key"); !errors.Is(e, ErrConflict) {
		t.Fatal("second delete operation accepted", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("request released reservation", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	auth, e := s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || auth.DeleteOperationID != d.OperationID {
		t.Fatal("cleanup incorrectly requires Ready", e)
	}
	if e = executiongrant.VerifyDeleteFor(s.signer.PublicKey(), auth.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, d.OperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	receipt := deleteReceipt(c, d, prior)
	done, replayed, e := s.CompleteDelete(ctx, cert, receipt)
	if e != nil || replayed || !done.ResourcesReleased || done.ObservedState != "deleted" {
		t.Fatal(done, e)
	}
	wantCompletion(t, ctx, db, "machine.delete", c.MachineID, d.OperationID, c.NodeID)
	events := auditCount(t, ctx, db)
	replay, replayed, e := s.CompleteDelete(ctx, cert, receipt)
	if e != nil || !replayed || !reflect.DeepEqual(done, replay) {
		t.Fatal("completion replay changed", e)
	}
	if auditCount(t, ctx, db) != events {
		t.Fatal("replayed delete receipt recorded an event")
	}
	if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("completed authorization replay failed", e)
	}
	var correct bool
	if e = db.QueryRowContext(ctx, `SELECT m.observed_state='deleted' AND m.desired_state='deleted' AND r.released_at IS NOT NULL AND o.status='succeeded' AND o.revision=2 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id JOIN machine_deletions d ON d.machine_id=m.id JOIN operations o ON o.id=d.operation_id WHERE m.id=$1`, c.MachineID).Scan(&correct); e != nil || !correct {
		t.Fatal("incomplete deletion", e)
	}
	late := prior
	late.ReportKey = strings.Repeat("e", 32)
	late.Status.State = "running"
	late.Status.StoppedAt = nil
	late.Status.Evidence.CleanupVerified = false
	observed, _, e := s.ObserveRuntime(ctx, cert, late)
	if e != nil || observed.Applied || observed.ObservedState != "deleted" || observed.ReservationsHeld {
		t.Fatal("late report revived deletion", observed, e)
	}
	changed := receipt
	changed.DeletedAt = changed.DeletedAt.Add(time.Second)
	if _, _, e = s.CompleteDelete(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed receipt accepted", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp()`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, receipt); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked replay accepted", e)
	}
}
func TestDeletionRejectsPendingAndUnboundReceipt(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	if _, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "key"); !errors.Is(e, ErrConflict) {
		t.Fatal("pending delete admitted", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action='machine.delete'`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "key")
	if e != nil {
		t.Fatal(e)
	}
	r := deleteReceipt(c, d, prior)
	r.ProfileSHA256 = strings.Repeat("f", 64)
	if _, _, e = s.CompleteDelete(ctx, cert, r); !errors.Is(e, ErrConflict) {
		t.Fatal("unbound profile accepted", e)
	}
}
func TestDeletionCompletionOutboxFailureRollsBackRelease(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "key")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT reject_delete_events CHECK(operation_id<>'`+d.OperationID+`' OR event_type='operation.requested')`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(c, d, prior)); e == nil {
		t.Fatal("outbox failure ignored")
	}
	var intact bool
	if e = db.QueryRowContext(ctx, `SELECT m.observed_state='stopped' AND r.released_at IS NULL AND d.completed_at IS NULL AND o.status='pending' AND o.revision=0 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id JOIN machine_deletions d ON d.machine_id=m.id JOIN operations o ON o.id=d.operation_id WHERE m.id=$1`, c.MachineID).Scan(&intact); e != nil || !intact {
		t.Fatal("partial deletion committed", e)
	}
}

func TestDeletionCompletionRequiresOriginalAdmission(t *testing.T) {
	s, db, ctx, cert, c, prior := deletionFixture(t)
	d, replay, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete-drift")
	if err != nil || replay {
		t.Fatal("delete admission", err)
	}
	receipt := deleteReceipt(c, d, prior)
	request := deleteRequestBytes(c.MachineID)
	digest := sha256.Sum256(request)
	events := auditCount(t, ctx, db)
	for _, tc := range []struct {
		field           string
		wrong, original any
	}{
		{"project_id", "foreign-project", "project"},
		{"action", "machine.stop", "machine.delete"},
		{"status", "running", "pending"},
		{"revision", 1, 0},
		{"observed_state", "{}", nil},
		{"desired_state", string(deleteStopRequestBytes(c.MachineID, d.OperationID)), string(request)},
		{"request_sha256", make([]byte, sha256.Size), digest[:]},
	} {
		t.Run(tc.field, func(t *testing.T) {
			set := func(value any) {
				t.Helper()
				result, err := db.ExecContext(ctx, "UPDATE operations SET "+tc.field+"=$1 WHERE id=$2", value, d.OperationID)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one changed operation", n, err)
				}
			}
			set(tc.wrong)
			defer set(tc.original)
			got, replay, err := s.CompleteDelete(ctx, cert, receipt)
			if !errors.Is(err, ErrConflict) || replay || got != (DeletionCompletion{}) {
				t.Fatal("changed admission returned a completion", got, replay, err)
			}
			var intact bool
			err = db.QueryRowContext(ctx, `SELECT m.observed_state='stopped' AND m.desired_state='deleted'
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
 AND d.completed_at IS NULL AND d.receipt_sha256 IS NULL AND d.runtime_receipt IS NULL AND d.completion IS NULL
 AND NOT EXISTS (SELECT 1 FROM operation_transitions WHERE operation_id=d.operation_id)
 AND NOT EXISTS (SELECT 1 FROM outbox_events WHERE operation_id=d.operation_id AND event_type<>'operation.requested')
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id
 JOIN machine_deletions d ON d.machine_id=m.id WHERE d.operation_id=$1`, d.OperationID).Scan(&intact)
			if err != nil || !intact || auditCount(t, ctx, db) != events {
				t.Fatal("changed admission modified deletion state", err)
			}
		})
	}
	done, replay, err := s.CompleteDelete(ctx, cert, receipt)
	if err != nil || replay || !done.ResourcesReleased || done.OperationID != d.OperationID {
		t.Fatal("restored admission", done, replay, err)
	}
	again, replay, err := s.CompleteDelete(ctx, cert, receipt)
	if err != nil || !replay || again != done {
		t.Fatal("completion replay", again, replay, err)
	}
}
