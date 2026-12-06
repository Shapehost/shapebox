//go:build integration

package machines

import (
	"errors"
	"testing"
)

// CKP-104: a revoked node can deliver no disposal receipt, so the CP refuses
// to admit a new resume disposal for a machine on it. Revocation is the only
// cause of the refusal: with the revoke undone (a test-only row edit; the
// product has no un-revoke) the same request is admitted. An operation
// admitted before a revoke still replays after it.
func TestResumeDisposalRefusedOnRevokedNode(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "first-attempt")
	cp := disposalRetireAttempt(t, s, db, ctx, cert, current, "retire-revoked")
	retirementID := cp.ResumeRetirementCommand.OperationID
	var state string
	if e := db.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id=$1`, current.NodeID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	revoke := func(on bool) {
		t.Helper()
		var e error
		if on {
			_, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=$1`, current.NodeID)
		} else {
			_, e = db.ExecContext(ctx, `UPDATE nodes SET state=$2,revoked_at=NULL WHERE id=$1`, current.NodeID, state)
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	rows := func() (n int) {
		t.Helper()
		if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM checkpoint_resume_disposals)+(SELECT count(*) FROM operations WHERE action='machine.checkpoint.resume-dispose')`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	revoke(true)
	before := rows()
	if _, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "dispose", retirementID); !errors.Is(e, ErrConflict) {
		t.Fatal("new disposal admitted on a revoked node", e)
	}
	if rows() != before {
		t.Fatal("refused admission left an operation or disposal row")
	}
	revoke(false)
	admitted, replay, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "dispose", retirementID)
	if e != nil || replay {
		t.Fatal("the same request refused on a node that is not revoked", e)
	}
	revoke(true)
	again, replay, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "dispose", retirementID)
	if e != nil || !replay || again.OperationID != admitted.OperationID {
		t.Fatal("an admitted disposal no longer replays after a revoke", e)
	}
}
