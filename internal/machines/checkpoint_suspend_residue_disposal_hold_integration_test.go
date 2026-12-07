//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The delete of a disposed machine releases the disposed checkpoint's hold
// only when that hold is the machine's only unreleased checkpoint hold: any
// other unreleased checkpoint reservation of the machine refuses the delete
// (suspendDisposedHold), and the delete is admitted once it is released.
func TestCheckpointSuspendResidueDisposalDeleteRefusesAnotherCheckpointHold(t *testing.T) {
	s, db, ctx, cert, _, r, _ := heldR4Checkpoint(t)
	o, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "residue")
	if errors.Is(e, ErrUnauthorized) {
		if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
			t.Fatal(e)
		}
		o, _, e = s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "residue")
	}
	if e != nil {
		t.Fatal("admission", e)
	}
	if _, _, e = s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, disposalResultFor(o.Command, time.Now())); e != nil {
		t.Fatal("complete", e)
	}
	// A second checkpoint of the machine whose reservation is still held.
	other, otherSuspend := strings.Repeat("c", 32), strings.Repeat("d", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) SELECT $2,project_id,action,'rv989-other-suspend',request_sha256,desired_state FROM operations WHERE id=$1`, r.SuspendCommand.Source.SuspendOperationID, otherSuspend); e != nil {
		t.Fatal("second suspend operation fixture", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_checkpoints SELECT (jsonb_populate_record(c, jsonb_build_object('id',$2::text,'state','aborted','suspend_operation_id',$3::text))).* FROM machine_checkpoints c WHERE c.id=$1`, r.ID, other, otherSuspend); e != nil {
		t.Fatal("second checkpoint fixture", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) SELECT $2,project_id,node_id,disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID, other); e != nil {
		t.Fatal("second hold fixture", e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, r.MachineID, "delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("delete with another checkpoint hold", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt='{"version":1}'::jsonb WHERE checkpoint_id=$1`, other); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Delete(ctx, "operator", execProject, r.MachineID, "delete"); e != nil {
		t.Fatal("delete once the other hold is released", e)
	}
}
