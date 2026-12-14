//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/guestexec"
)

// Exercise the actual completion transaction behind machine_execs.D.
// The scratch delete guard says nothing about receipt replay or ACK.
func TestTransferFenceExecRetirement(t *testing.T) {
	f := transferEventFixture(t)
	ctx, machine := f.ctx, f.first.MachineID
	batch := execRetirementBatch(t, f.s, f.db, ctx, f.cert, f.first)
	c := batch.Command
	if _, err := f.s.AuthorizeExecRetirement(ctx, f.cert, c); err != nil {
		t.Fatal(err)
	}
	hash, err := c.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	receipt := guestexec.RetirementReceipt{Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash,
		OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix,
		RetiredCount: uint64(len(c.Entries)), CompletedAt: time.Now().UTC()}
	complete := func() (ExecRetirement, error) {
		return f.s.CompleteExecRetirement(ctx, f.cert, c, receipt)
	}
	// The legacy fixture has no admission floor. A failed completion
	// must roll back even the first insertion of the project watermark.
	if f.count(t, `SELECT count(*) FROM exec_request_watermarks WHERE project_id=$1`, execProject) != 0 {
		t.Fatal("unexpected admission floor")
	}
	state := func() string {
		t.Helper()
		var digest string
		if err := f.db.QueryRowContext(ctx, `SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(e ORDER BY id) FROM machine_execs e),
 (SELECT jsonb_agg(w ORDER BY project_id) FROM exec_request_watermarks w),
 (SELECT jsonb_agg(r ORDER BY owner_operation_id) FROM exec_helper_retirements r))::text)`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := state()
	pending := func() {
		t.Helper()
		if _, err := f.s.AckExecRetirement(ctx, f.cert, c); !errors.Is(err, ErrConflict) {
			t.Fatal("acknowledged refused completion", err)
		}
		next, err := f.s.NextExecRetirement(ctx, f.cert)
		if err != nil || !reflect.DeepEqual(next, batch) || state() != before {
			t.Fatal("refusal changed retirement, exec evidence or admission floor", err)
		}
	}
	owner := transferEventTx(t, f)
	if _, err := owner.ExecContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine); err != nil {
		t.Fatal(err)
	}
	_, err = complete()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "55P03" {
		t.Fatal("busy machine", err)
	}
	pending()
	// Also exercise the update path for an existing, lower floor.
	f.exec(t, `INSERT INTO exec_request_watermarks(project_id,reject_through_unix) VALUES($1,$2)`, execProject, c.RejectThroughUnix-1)
	before = state()
	if _, err = owner.ExecContext(ctx, `INSERT INTO test_transfer_hold VALUES($1)`, machine); err != nil {
		t.Fatal(err)
	}
	if err = owner.Commit(); err != nil {
		t.Fatal(err)
	}
	_, err = complete()
	checkTransferRefusal(t, err)
	pending()
	f.exec(t, `DELETE FROM test_transfer_hold WHERE machine_id=$1`, machine)

	// Inject a hold inside the transaction after the first deletion. This
	// deliberately tests rollback, not a possible concurrent lock ordering.
	f.exec(t, `CREATE FUNCTION test_hold_after_first() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  INSERT INTO test_transfer_hold VALUES(OLD.machine_id);
  RETURN OLD;
 END $$;
 CREATE TRIGGER test_hold_after_first AFTER DELETE ON machine_execs FOR EACH ROW EXECUTE FUNCTION test_hold_after_first()`)
	_, err = complete()
	checkTransferRefusal(t, err)
	pending()
	if f.count(t, `SELECT count(*) FROM test_transfer_hold`) != 0 {
		t.Fatal("injected hold survived rollback")
	}
	f.exec(t, `DROP TRIGGER test_hold_after_first ON machine_execs`)

	done, err := complete()
	if err != nil || done.Receipt == nil || *done.Receipt != receipt || done.Acknowledged ||
		f.count(t, `SELECT count(*) FROM machine_execs`) != 1 ||
		f.count(t, `SELECT count(*) FROM machine_execs WHERE request_key='legacy-retained'`) != 1 ||
		f.count(t, `SELECT count(*) FROM exec_request_watermarks WHERE project_id=$1 AND reject_through_unix=$2`, execProject, c.RejectThroughUnix) != 1 {
		t.Fatal("retirement retry", err)
	}
	// A repeated receipt takes no DELETE path. ACK updates the separate
	// retirement row. Record both behaviors for the transfer policy review.
	f.exec(t, `INSERT INTO test_transfer_hold VALUES($1)`, machine)
	committed := state()
	if replay, err := complete(); err != nil || !reflect.DeepEqual(replay, done) || state() != committed {
		t.Fatal("lost completion reply", err)
	}
	if ack, err := f.s.AckExecRetirement(ctx, f.cert, c); err != nil || !ack.Acknowledged || ack.Receipt == nil || *ack.Receipt != receipt {
		t.Fatal("receipt acknowledgement", err)
	}
	if f.count(t, `SELECT count(*) FROM exec_helper_retirements WHERE machine_id=$1 AND acknowledged AND receipt IS NOT NULL`, machine) != 1 {
		t.Fatal("acknowledgement missing")
	}
}
