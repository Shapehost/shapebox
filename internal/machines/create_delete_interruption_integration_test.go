//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Model a never-started recovery whose deletion fails after the release
// UPDATE. After an exact retry commits, replay both lost admission replies
// and the node's receipt while another machine owns the only slot.
func TestN3InterruptedCreateDeleteSettlementRetry(t *testing.T) {
	f, c, machine, cert := n3Fixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	initial, replay, err := f.s.Create(ctx, "operator", "project", "n3", f.template.ID)
	if err != nil || !replay || initial.ID != machine || initial.OperationID != c.OperationID {
		t.Fatal("original admission", replay, err)
	}
	stopped := runtimeReport(c, "stopped", false)
	if observed, replay, err := f.s.ObserveRuntime(ctx, cert, stopped); err != nil || replay || !observed.Applied {
		t.Fatal("interrupted create recovery", replay, err)
	}
	const key = "n3-lost-delete"
	deletion, replay, err := f.s.Delete(ctx, "operator", "project", machine, key)
	if err != nil || replay {
		t.Fatal("delete admission", replay, err)
	}
	receipt := deleteReceipt(c, deletion, stopped)
	before := createRows(t, f)
	beforeAudit := auditCount(t, ctx, f.db)
	// This is the last outbox event, after the machine, reservation,
	// operation transitions and deletion receipt have all been written.
	if _, err := f.db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT n3_final_event CHECK(operation_id<>'`+deletion.OperationID+`' OR event_type<>'machine.runtime_observed')`); err != nil {
		t.Fatal(err)
	}
	var check *pgconn.PgError
	if result, replay, err := f.s.CompleteDelete(ctx, cert, receipt); !errors.As(err, &check) || check.Code != "23514" || check.ConstraintName != "n3_final_event" || replay || result.ResourcesReleased {
		t.Fatal("expected a rolled-back final event", result, replay, err)
	}
	if rows := createRows(t, f); !reflect.DeepEqual(rows, before) || auditCount(t, ctx, f.db) != beforeAudit {
		t.Fatal("failed settlement changed counts", before, rows)
	}
	var intact bool
	if err := f.db.QueryRowContext(ctx, `SELECT m.observed_state='stopped' AND m.desired_state='deleted' AND
  d.completed_at IS NULL AND d.receipt_sha256 IS NULL AND d.runtime_receipt IS NULL AND d.completion IS NULL AND
  o.status='pending' AND o.revision=0 FROM machine_deletions d JOIN machines m ON m.id=d.machine_id
  JOIN operations o ON o.id=d.operation_id WHERE d.operation_id=$1`, deletion.OperationID).Scan(&intact); err != nil || !intact {
		t.Fatal("partial settlement", err)
	}
	if compute, disk, held := n3Held(t, f, machine); compute || !disk || !held {
		t.Fatal("disk hold changed after rollback")
	}
	const nextKey = "n3-next-machine"
	if _, _, err := f.s.Create(ctx, "operator", "project", nextKey, f.template.ID); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("reused a still-held disk", err)
	}
	if _, err := f.db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT n3_final_event`); err != nil {
		t.Fatal(err)
	}

	// Simulate overlapping delivery after the node missed its response.
	type outcome struct {
		result DeletionCompletion
		replay bool
		err    error
	}
	const deliveries = 8
	var results [deliveries]outcome
	var wg sync.WaitGroup
	for i := range deliveries {
		wg.Go(func() {
			v, r, e := f.s.CompleteDelete(ctx, cert, receipt)
			results[i] = outcome{v, r, e}
		})
	}
	wg.Wait()
	completed := results[0].result
	fresh := 0
	for _, got := range results {
		if got.err != nil || !got.result.ResourcesReleased || got.result.OperationID != deletion.OperationID || got.result.MachineID != machine {
			t.Fatal("receipt retry", got)
		}
		if !got.replay {
			fresh++
		}
		if completed != got.result {
			t.Fatal("receipt retries diverged")
		}
	}
	if fresh != 1 {
		t.Fatalf("got %d fresh completions, want one", fresh)
	}
	wantCompletion(t, ctx, f.db, "machine.delete", machine, deletion.OperationID, c.NodeID)
	if rows := createRows(t, f); rows["operation_transitions"] != before["operation_transitions"]+2 || rows["outbox_events"] != before["outbox_events"]+3 {
		t.Fatal("expected exactly two transitions and one runtime observation", before, rows)
	}
	next, replay, err := f.s.Create(ctx, "operator", "project", nextKey, f.template.ID)
	if err != nil || replay || next.ID == machine || next.OperationID == initial.OperationID {
		t.Fatal("successor admission", replay, err)
	}
	settled := createRows(t, f)
	settledAudit := auditCount(t, ctx, f.db)
	if got, replay, err := f.s.Create(ctx, "operator", "project", "n3", f.template.ID); err != nil || !replay || !reflect.DeepEqual(got, initial) {
		t.Fatal("original create replay", replay, err)
	}
	if got, replay, err := f.s.Delete(ctx, "operator", "project", machine, key); err != nil || !replay || got != deletion {
		t.Fatal("original deletion replay", replay, err)
	}
	if got, replay, err := f.s.CompleteDelete(ctx, cert, receipt); err != nil || !replay || got != completed {
		t.Fatal("original settlement replay", replay, err)
	}
	if _, _, err := f.s.Delete(ctx, "operator", "project", next.ID, key); !errors.Is(err, ErrConflict) {
		t.Fatal("changed delete target", err)
	}
	if rows := createRows(t, f); !reflect.DeepEqual(rows, settled) || auditCount(t, ctx, f.db) != settledAudit {
		t.Fatal("old replies changed settled counts", settled, rows)
	}
	if _, _, held := n3Held(t, f, machine); held {
		t.Fatal("original hold revived")
	}
	if compute, disk, held := n3Held(t, f, next.ID); !compute || !disk || !held {
		t.Fatal("successor hold lost")
	}
	command, err := f.s.NextCommand(ctx, cert)
	if err != nil || command == nil || command.MachineID != next.ID || command.OperationID != next.OperationID {
		t.Fatal("expected only successor delivery", err)
	}
	if _, err := f.s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); err != nil {
		t.Fatal(err)
	}
	if extra, err := f.s.NextCommand(ctx, cert); err != nil || extra != nil {
		t.Fatal("unexpected additional delivery", err)
	}
	assertCapacityInvariant(t, f.db, ctx)
}
