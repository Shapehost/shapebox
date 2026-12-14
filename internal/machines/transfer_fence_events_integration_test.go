//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Model only the events identified by migrations.TestTransferFenceWriterEvents.
// The fixture owns a private migrated schema. No production trigger is changed.
// A fence belongs to an existing machine, so the machines INSERT probe is a
// conflicting replay. A fresh successor has no pre-existing machine to lock.
const scratchTransferEvents = `
CREATE TABLE test_transfer_hold(machine_id text PRIMARY KEY REFERENCES machines(id));
CREATE FUNCTION test_transfer_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ids text[]; target text;
BEGIN
 IF TG_TABLE_NAME='machines' THEN ids:=ARRAY[NEW.id];
 ELSIF TG_OP='DELETE' THEN ids:=ARRAY[OLD.machine_id];
 ELSIF TG_OP='UPDATE' THEN ids:=ARRAY[OLD.machine_id,NEW.machine_id];
 ELSE ids:=ARRAY[NEW.machine_id]; END IF;
 FOR target IN SELECT DISTINCT unnest(ids) ORDER BY 1 LOOP
  IF TG_OP='DELETE' THEN
   -- Retention already owns child locks. Do not queue behind a machine
   -- owner that could need those same children.
   PERFORM id FROM machines WHERE id=target FOR SHARE NOWAIT;
  ELSE
   PERFORM id FROM machines WHERE id=target FOR SHARE;
  END IF;
  IF EXISTS(SELECT FROM test_transfer_hold WHERE machine_id=target) THEN
   RAISE EXCEPTION 'fixture transfer held' USING ERRCODE='23514',CONSTRAINT='test_transfer_guard';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER test_transfer_guard BEFORE INSERT ON machines FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE INSERT ON machine_command_receipts FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE INSERT OR UPDATE ON machine_reservations FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE DELETE ON machine_execs FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE DELETE ON terminal_sessions FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE DELETE ON desktop_sessions FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE DELETE ON preview_routes FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();
CREATE TRIGGER test_transfer_guard BEFORE DELETE ON file_transfers FOR EACH ROW EXECUTE FUNCTION test_transfer_guard();`

func transferEventFixture(t *testing.T) *retentionFixture {
	t.Helper()
	f := newRetentionFixture(t)
	f.exec(t, scratchTransferEvents)
	return f
}

func checkTransferRefusal(t *testing.T, err error) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "test_transfer_guard" {
		t.Fatalf("expected scratch transfer refusal, got %v", err)
	}
}

func transferEventTx(t *testing.T, f *retentionFixture) *sql.Tx {
	t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

func TestTransferFenceDirectEvents(t *testing.T) {
	f := transferEventFixture(t)
	ctx, source := f.ctx, f.first.MachineID
	// Exercise an actual new machine insert. Reserve the unacknowledged
	// machine as an independent target for receipt and reservation inserts.
	pending, _, err := f.s.Create(ctx, "operator", execProject, "transfer-pending", f.template.ID)
	if err != nil {
		t.Fatal(err)
	}
	if f.exec(t, `DELETE FROM machine_reservations WHERE machine_id=$1`, pending.ID) != 1 {
		t.Fatal("missing pending charge")
	}
	job, _, err := f.s.AdmitExec(ctx, "operator", execProject, source, "retire", execInput())
	if err != nil {
		t.Fatal(err)
	}
	command, err := f.s.NextExec(ctx, f.cert)
	if err != nil || command == nil || command.ExecID != job.ID {
		t.Fatal("missing exec", err)
	}
	if _, err = f.s.CompleteExec(ctx, f.cert, *command, execResult(*command)); err != nil {
		t.Fatal(err)
	}
	// Include the complete rows so even a same-count replacement is visible.
	snapshot := func(t *testing.T) string {
		t.Helper()
		var digest string
		if err := f.db.QueryRowContext(ctx, `SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(m ORDER BY id) FROM machines m),
 (SELECT jsonb_agg(c ORDER BY operation_id) FROM machine_command_receipts c),
 (SELECT jsonb_agg(r ORDER BY machine_id) FROM machine_reservations r),
 (SELECT jsonb_agg(e ORDER BY id) FROM machine_execs e))::text)`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := snapshot(t)
	// Each unfenced control must reach the intended row and pass deferred
	// checks. Roll back so the fenced probe sees precisely the same inputs.
	for _, tc := range []struct {
		name, held, statement string
		args                  []any
		rows                  int64
	}{
		{"machines.I", source, `INSERT INTO machines SELECT * FROM machines WHERE id=$1 ON CONFLICT(id) DO NOTHING`, []any{source}, 0},
		{"machine_command_receipts.I", pending.ID, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256)
 SELECT operation_id,id,assignment_id,node_id,repeat('e',64) FROM machines WHERE id=$1`, []any{pending.ID}, 1},
		{"machine_reservations.I", pending.ID, `INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib)
 SELECT id,node_id,project_id,1,768,768 FROM machines WHERE id=$1`, []any{pending.ID}, 1},
		{"machine_reservations.U", source, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, []any{source}, 1},
		{"old lineage", source, `UPDATE machine_reservations SET machine_id=$2 WHERE machine_id=$1`, []any{source, pending.ID}, 1},
		{"new lineage", pending.ID, `UPDATE machine_reservations SET machine_id=$2 WHERE machine_id=$1`, []any{source, pending.ID}, 1},
		{"machine_execs.D", source, `DELETE FROM machine_execs WHERE id=$1 AND completion IS NOT NULL`, []any{job.ID}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := transferEventTx(t, f)
			r, err := control.ExecContext(ctx, tc.statement, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := r.RowsAffected(); err != nil || n != tc.rows {
				t.Fatal("control rows", n, err)
			}
			if _, err = control.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				t.Fatal(err)
			}
			if err = control.Rollback(); err != nil {
				t.Fatal(err)
			}
			tx := transferEventTx(t, f)
			if _, err = tx.ExecContext(ctx, `INSERT INTO test_transfer_hold VALUES($1)`, tc.held); err != nil {
				t.Fatal(err)
			}
			_, err = tx.ExecContext(ctx, tc.statement, tc.args...)
			checkTransferRefusal(t, err)
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			if f.count(t, `SELECT count(*) FROM test_transfer_hold`) != 0 || snapshot(t) != before {
				t.Fatal("partial transaction survived rollback")
			}
		})
	}
}

func TestTransferFencePruneEvents(t *testing.T) {
	for _, surface := range retentionSurfaces {
		t.Run(surface.table+".D", func(t *testing.T) {
			f := transferEventFixture(t)
			var v sessionSurface
			for _, candidate := range sessionSurfaces {
				if candidate.table == surface.table {
					v = candidate
				}
			}
			if v.name != surface.name {
				t.Fatal("unknown retention surface")
			}
			makeOld := func(machine, key string) string {
				t.Helper()
				id, err := surface.create(f, f.p, machine, key)
				if err != nil {
					t.Fatal(err)
				}
				addRetentionChildren(t, f, v.name, id)
				if err = surface.end(f, f.p, machine, id); err != nil {
					t.Fatal(err)
				}
				f.exec(t, surface.age, id, "72 hours")
				return id
			}
			held, free := makeOld(f.first.MachineID, "held"), makeOld(f.second.MachineID, "free")
			children := retentionChildren(t, f, v.name, held) + retentionChildren(t, f, v.name, free)
			prune := func(ids string) (int, error) {
				return f.s.pruneSessionBatch(f.ctx, v, execProject, ids, time.Now().Add(-48*time.Hour))
			}
			both := `["` + free + `","` + held + `"]`
			unchanged := func() {
				t.Helper()
				if f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id IN ($1,$2)`, held, free) != 2 ||
					f.count(t, `SELECT count(*) FROM session_record_tombstones`) != 0 ||
					retentionChildren(t, f, v.name, held)+retentionChildren(t, f, v.name, free) != children {
					t.Fatal("partial prune escaped rollback")
				}
			}
			owner := transferEventTx(t, f)
			if _, err := owner.ExecContext(f.ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, f.first.MachineID); err != nil {
				t.Fatal(err)
			}
			n, err := prune(both)
			var pg *pgconn.PgError
			if n != 0 || !errors.As(err, &pg) || pg.Code != "55P03" {
				t.Fatal("expected busy machine refusal", n, err)
			}
			unchanged()
			if _, err = owner.ExecContext(f.ctx, `INSERT INTO test_transfer_hold VALUES($1)`, f.first.MachineID); err != nil {
				t.Fatal(err)
			}
			if err = owner.Commit(); err != nil {
				t.Fatal(err)
			}
			n, err = prune(both)
			checkTransferRefusal(t, err)
			if n != 0 {
				t.Fatal("reported partial prune")
			}
			unchanged()
			if n, err = prune(`["` + free + `"]`); n != 1 || err != nil {
				t.Fatal("unrelated maintenance failed", n, err)
			}
			if f.count(t, `SELECT count(*) FROM session_record_tombstones WHERE id=$1 AND machine_id=$2`, free, f.second.MachineID) != 1 ||
				f.count(t, `SELECT count(*) FROM `+v.table+` WHERE id=$1`, held) != 1 || retentionChildren(t, f, v.name, free) != 0 {
				t.Fatal("wrong session pruned")
			}
		})
	}
}

func TestTransferFenceReservationRace(t *testing.T) {
	f := transferEventFixture(t)
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{true: "commit", false: "rollback"}[commit], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			owner, writer := transferEventTx(t, f), transferEventTx(t, f)
			source := f.first.MachineID
			var blocker, waiter int
			if err := owner.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE`, source).Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.ExecContext(ctx, `INSERT INTO test_transfer_hold VALUES($1)`, source); err != nil {
				t.Fatal(err)
			}
			if err := writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&waiter); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var id string
				err := writer.QueryRowContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1 RETURNING machine_id`, source).Scan(&id)
				done <- err
			}()
			waitForUpgradeBlock(t, f.db, ctx, blocker, waiter, done)
			if commit {
				if err := owner.Commit(); err != nil {
					t.Fatal(err)
				}
				checkTransferRefusal(t, <-done)
			} else {
				if err := owner.Rollback(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Rollback(); err != nil {
				t.Fatal(err)
			}
			if f.count(t, `SELECT count(*) FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL`, source) != 1 {
				t.Fatal("charge escaped rollback")
			}
		})
	}
}

// In the reverse order, admission must wait for the writer and re-read
// eligibility in a new statement under the machine lock. A stale pre-lock
// observation would admit the fence on an already released compute charge.
func TestTransferFenceReservationWriterFirst(t *testing.T) {
	f := transferEventFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	source := f.first.MachineID
	writer, admit := transferEventTx(t, f), transferEventTx(t, f)
	var blocker, waiter int
	if err := writer.QueryRowContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1 RETURNING pg_backend_pid()`, source).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	if err := admit.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL`, source).Scan(&waiter); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var id string
		done <- admit.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, source).Scan(&id)
	}()
	waitForUpgradeBlock(t, f.db, ctx, blocker, waiter, done)
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	result, err := admit.ExecContext(ctx, `INSERT INTO test_transfer_hold SELECT machine_id FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL`, source)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 0 {
		t.Fatal("admitted stale charge", n, err)
	}
	if err := admit.Commit(); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM test_transfer_hold`) != 0 || f.count(t, `SELECT count(*) FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NOT NULL`, source) != 1 {
		t.Fatal("inconsistent charge after admission")
	}
}
