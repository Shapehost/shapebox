//go:build integration

package machines

import (
	"testing"
	"time"
)

func TestCheckpointSuspendResidueDisposalCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, r, _ := heldR4Checkpoint(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	holds := suspendDisposalHolds(t, db, ctx, r)
	initial := auditCount(t, ctx, db)
	var id string
	admit := func(store *Store) (SuspendResidueDisposalOperation, bool, error) {
		return store.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "residue")
	}
	for _, commit := range []bool{false, true, true} {
		got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "admission", err, got, replay)
		var current string
		var requested int
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT operation_id FROM checkpoint_suspend_residue_disposals WHERE checkpoint_id=$1),''),
 (SELECT count(*) FROM outbox_events JOIN checkpoint_suspend_residue_disposals USING(operation_id) WHERE checkpoint_id=$1 AND event_type='operation.requested')`, r.ID).Scan(&current, &requested)
		n := 0
		if commit {
			n = 1
		}
		if err != nil || (current != "") != commit || (id != "" && id != current) || requested != n || auditCount(t, ctx, db) != initial+n || suspendDisposalHolds(t, db, ctx, r) != holds {
			t.Fatal("admission persistence", requested, err)
		}
		id = current
	}
	op, replay, err := admit(s)
	if err != nil || !replay || op.OperationID != id || !op.Command.Valid() {
		t.Fatal("admission retry", err)
	}
	hash := op.Command.SHA256()
	read := func(store *Store) (SuspendResidueDisposalOperation, error) {
		return store.GetCheckpointSuspendResidueDisposal(ctx, "admin", execProject, r.MachineID)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := read(fault)
		checkRecoveryError(t, "operator read", err, got)
		next, err := fault.NextCheckpointSuspendResidueDisposal(ctx, cert)
		checkRecoveryError(t, "node delivery", err, next)
		grant, err := fault.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, id, hash)
		checkRecoveryError(t, "grant", err, grant)
	}
	next, err := s.NextCheckpointSuspendResidueDisposal(ctx, cert)
	if err != nil || next == nil || next.Command.SHA256() != hash {
		t.Fatal("confirmed delivery", err)
	}
	grant, err := s.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, id, hash)
	if err != nil || grant.Payload.OperationID != id || grant.Payload.CommandSHA256 != hash {
		t.Fatal("confirmed grant", err)
	}
	result := disposalResultFor(op.Command, time.Now().UTC())
	complete, _, err := s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, result)
	if err != nil || complete.Receipt == nil {
		t.Fatal("complete", err)
	}
	for _, commit := range []bool{false, true} {
		got, err := read(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "terminal read", err, got)
	}
	final, err := read(s)
	if err != nil || final.OperationID != id || !sameCheckpointJSON(final.Receipt, result) || suspendDisposalHolds(t, db, ctx, r) != holds {
		t.Fatal("receipt retry", err)
	}
}
