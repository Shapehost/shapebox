//go:build integration

package machines

import (
	"errors"
	"testing"
	"time"
)

// Fill all but one of the node's 512 lifetime identities with separate
// sources whose pending operations cannot be decoded. Keep the sole
// valid deletion at the end of the queue.
func TestSnapshotQueueLastSourceAtLifetimeLimit(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	pair := snapshotReady(t, s, ctx, cert, source, "pair")
	target, _, err := s.DeleteSnapshot(ctx, "operator", "project", pair.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 SELECT md5(action||n),'project',action,action||n,decode(repeat('00',32),'hex'),'{}'
 FROM generate_series(1,511) n CROSS JOIN (VALUES('machine.create'),('snapshot.create')) a(action)`,
		`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
 SELECT md5('src'||n),project_id,template_id,md5('machine.create'||n),md5('as'||n),node_id,node_generation_sha256,1,1,'stopped','stopped',md5('machine.create'||n)
 FROM machines CROSS JOIN generate_series(1,511) n`,
		`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines WHERE id IN (SELECT md5('src'||n) FROM generate_series(1,511)n)`,
		`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command)
 SELECT md5('snap'||n),'project',id,node_id,template_id,md5('snapshot.create'||n),'capturing','{}'
 FROM machines JOIN generate_series(1,511)n ON id=md5('src'||n)`,
		`INSERT INTO snapshot_operations(operation_id,snapshot_id,node_id,action,command,command_sha256,requested_at)
 SELECT create_operation_id,id,node_id,'create','{}',repeat('0',64),clock_timestamp()-interval '1 hour' FROM disk_snapshots WHERE state='capturing'`,
	} {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = db.QueryRowContext(ctx, `SELECT count(DISTINCT d.source_machine_id) FROM snapshot_operations o JOIN disk_snapshots d ON d.id=o.snapshot_id WHERE o.completed_at IS NULL`).Scan(&pending); err != nil || pending != 512 {
		t.Fatal("pending sources", pending, err)
	}
	// A single first candidate followed by at most 16 pages of 32.
	// The driver fails the final commit if this needs an 18th transaction.
	bounded := unconfirmedAfter(t, ctx, s, false, 17)
	started := time.Now()
	next, err := bounded.NextSnapshot(ctx, cert)
	if err != nil || next == nil || next.OperationID != target.OperationID {
		t.Fatal("last deletion starved", err)
	}
	t.Log("last source", time.Since(started))
	if _, err = s.AuthorizeSnapshot(ctx, cert, target.OperationID, target.CommandSHA256); err != nil {
		t.Fatal("deletion grant", err)
	}
	if got, err := s.NextSnapshotOutside(ctx, cert, []string{source.MachineID}); got != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("blocked queue returned work", err)
	}
}

// Hold the source row until the candidate query has picked its capture.
// The next read must use the settled source state before delivering work.
func TestSnapshotQueueSourceChangesWhilePolling(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	head, _, err := s.CreateSnapshot(ctx, "operator", "project", source.MachineID, "capture")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Create(ctx, "operator", "project", "other-source", head.TemplateID); err != nil {
		t.Fatal(err)
	}
	other, err := s.NextCommand(ctx, cert)
	if err != nil || other == nil || other.MachineID == source.MachineID {
		t.Fatal("other source", err)
	}
	if _, err = s.AckCommand(ctx, cert, other.OperationID, other.SHA256()); err != nil {
		t.Fatal(err)
	}
	snapshotStopFixture(t, s, ctx, cert, other, "operator", "project", true)
	pair := snapshotReady(t, s, ctx, cert, *other, "pair")
	target, _, err := s.DeleteSnapshot(ctx, "operator", "project", pair.ID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		gate, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Rollback()
		var pid int
		if err = gate.QueryRowContext(ctx, `UPDATE machines SET observed_state='running' WHERE id=$1 RETURNING pg_backend_pid()`, source.MachineID).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		type result struct {
			op  *SnapshotOperation
			err error
		}
		done := make(chan result, 1)
		go func() { op, err := s.NextSnapshot(ctx, cert); done <- result{op, err} }()
		for {
			var blocked bool
			if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case out := <-done:
				t.Fatal("poll skipped source lock", out.err)
			case <-time.After(5 * time.Millisecond):
			}
		}
		want := head.CreateOperationID
		if commit {
			want = target.OperationID
			err = gate.Commit()
		} else {
			err = gate.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
		out := <-done
		if out.err != nil || out.op == nil || out.op.OperationID != want {
			t.Fatal("wrong candidate after lock settled", commit, out.err)
		}
	}
	if _, err = s.AuthorizeSnapshot(ctx, cert, head.CreateOperationID, head.Command.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("changed source authorized", err)
	}
	if _, err = s.AuthorizeSnapshot(ctx, cert, target.OperationID, target.CommandSHA256); err != nil {
		t.Fatal("independent deletion", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machines SET observed_state='stopped' WHERE id=$1`, source.MachineID); err != nil {
		t.Fatal(err)
	}
	if next, err := s.NextSnapshot(ctx, cert); err != nil || next == nil || next.OperationID != head.CreateOperationID {
		t.Fatal("restored source failed to resume", err)
	}
}
