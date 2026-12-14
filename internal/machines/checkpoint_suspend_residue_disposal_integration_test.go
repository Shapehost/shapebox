//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// heldR4Checkpoint is a suspend whose typed failure (S1) and owner_lost
// observation (S2) are recorded: the checkpoint is suspend_recovery_required,
// the machine recovery_required, and the node advertises the S5b capability.
// The observation names two jail outputs left at rest.
func heldR4Checkpoint(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, CheckpointOperation, hostruntime.SuspendRecoveryObservation) {
	t.Helper()
	s, db, ctx, cert, c, r, _ := suspendingCheckpoint(t)
	if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, suspendReport(r, "snapshot_create", "deadline_exceeded")); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)||'{"checkpoint_suspend_recovery":1,"checkpoint_suspend_residue_disposal":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	o := suspendObservationFor(q, hostruntime.SuspendResidueOwnerLost)
	o.Residue = []hostruntime.SuspendResidueObject{{Name: "jail/checkpoint-" + r.ID + "-memory.bin", Device: 1, Inode: 7, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + r.ID + "-state.bin", Device: 1, Inode: 8, Bytes: 14749}}
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, o); e != nil {
		t.Fatal(e)
	}
	if state, observed := suspendRecoveryColumns(t, db, ctx, r.ID); state != "suspend_recovery_required" || observed != "recovery_required" {
		t.Fatal("fixture", state, observed)
	}
	return s, db, ctx, cert, c, r, o
}

// suspendDisposalHolds names every hold and the suspend operation's status.
func suspendDisposalHolds(t *testing.T, db *sql.DB, ctx context.Context, r CheckpointOperation) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT (SELECT row_to_json(v) FROM machine_checkpoint_reservations v WHERE v.checkpoint_id=$1) a,(SELECT row_to_json(v) FROM machine_reservations v WHERE v.machine_id=$2) b,(SELECT m.observed_state||'/'||m.desired_state FROM machines m WHERE m.id=$2) c) x`, r.ID, r.MachineID).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

func disposalResultFor(c hostruntime.SuspendResidueDisposalCommand, at time.Time) hostruntime.SuspendResidueDisposalResult {
	if at.Before(c.IssuedAt) {
		at = c.IssuedAt
	}
	return hostruntime.SuspendResidueDisposalResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Removed: append([]hostruntime.SuspendResidueObject{}, c.Observation.Residue...), CompletedAt: at.UTC()}
}

// CKP-105 follow-up S5b on PostgreSQL, end to end: only the platform operator
// (acting in the project) admits the R4 residue disposal, a project writer
// gets the typed refusal; the admission records its audit event and releases
// nothing; the node's delivery binds the grant to the disposal; the receipt
// settles the checkpoint as suspend_disposed with every hold kept; no start,
// resume, suspend or checkpoint delete returns the machine to service; the
// ordinary delete admits it and its completion releases both holds.
func TestCheckpointSuspendResidueDisposalEndToEnd(t *testing.T) {
	testSuspendResidueDisposalEndToEnd(t, false)
}

func TestCheckpointSuspendResidueDisposalCommitFailure(t *testing.T) {
	testSuspendResidueDisposalEndToEnd(t, true)
}

func testSuspendResidueDisposalEndToEnd(t *testing.T, inject bool) {
	s, db, ctx, cert, c, r, observation := heldR4Checkpoint(t)
	other := crossNodeCert(t, db, ctx)
	src := r.SuspendCommand.Source
	key := "residue"

	// Admission: who may admit it.
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "operator", execProject, r.MachineID, key); !errors.Is(e, ErrPlatformOperatorRequired) || !errors.Is(e, ErrUnauthorized) {
		t.Fatal("project writer", e)
	}
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "viewer", execProject, r.MachineID, key); !errors.Is(e, ErrUnauthorized) || errors.Is(e, ErrPlatformOperatorRequired) {
		t.Fatal("viewer", e)
	}
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, key); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("platform operator outside the project", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	// A writer naming another project's (or an unknown) machine gets the
	// unknown answer, never the typed refusal.
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "operator", execProject, strings.Repeat("0", 32), key); !errors.Is(e, ErrUnauthorized) || errors.Is(e, ErrPlatformOperatorRequired) {
		t.Fatal("writer, unknown machine", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities-'checkpoint_suspend_residue_disposal' WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, key); !errors.Is(e, ErrConflict) {
		t.Fatal("node without the capability", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_suspend_residue_disposal":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	// The delete is refused while the residue is held and not disposed.
	if _, _, e := s.Delete(ctx, "operator", execProject, r.MachineID, "early-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("delete before the disposal", e)
	}
	holds := suspendDisposalHolds(t, db, ctx, r)
	o, replay, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, key)
	if e != nil || replay || o.Receipt != nil || o.IssuerID != "admin" || o.CheckpointID != r.ID || !sameCheckpointJSON(o.Command.Observation, observation) || !o.Command.Valid() {
		t.Fatalf("admission %+v %v", o, e)
	}
	if again, replay, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, key); e != nil || !replay || again.OperationID != o.OperationID {
		t.Fatal("admission replay", replay, e)
	}
	if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "second"); !errors.Is(e, ErrConflict) {
		t.Fatal("a second disposal of one checkpoint", e)
	}
	if after := suspendDisposalHolds(t, db, ctx, r); after != holds {
		t.Fatalf("admission changed holds:\n%s\n%s", holds, after)
	}
	var events int
	var family string
	if e = db.QueryRowContext(ctx, `SELECT count(*),max(details->>'family') FROM audit_events WHERE action='checkpoint.dispose' AND operation_id=$1 AND actor_id='admin' AND platform_admin AND outcome='accepted' AND target_id=$2`, o.OperationID, r.MachineID).Scan(&events, &family); e != nil || events != 1 || family != "machine.checkpoint.suspend-residue-dispose" {
		t.Fatal("audit event", events, family, e)
	}
	if got, e := s.GetCheckpointSuspendResidueDisposal(ctx, "admin", execProject, r.MachineID); e != nil || got.OperationID != o.OperationID {
		t.Fatal("operator read", e)
	}
	if _, e := s.GetCheckpointSuspendResidueDisposal(ctx, "operator", execProject, r.MachineID); !errors.Is(e, ErrPlatformOperatorRequired) {
		t.Fatal("writer read", e)
	}

	// Delivery: only the node, bound to the disposal.
	if next, e := s.NextCheckpointSuspendResidueDisposal(ctx, other); e != nil || next != nil {
		t.Fatal("other node's next", next, e)
	}
	next, e := s.NextCheckpointSuspendResidueDisposal(ctx, cert)
	if e != nil || next == nil || next.OperationID != o.OperationID {
		t.Fatal("next", next, e)
	}
	hash := o.Command.SHA256()
	if _, e = s.AuthorizeCheckpointSuspendResidueDisposal(ctx, other, o.OperationID, hash); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node authorized", e)
	}
	if _, e = s.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, o.OperationID, strings.Repeat("0", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("other command authorized", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, o.OperationID, hash); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("issuer no longer a platform operator", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	g, e := s.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, o.OperationID, hash)
	if e != nil {
		t.Fatal("authorize", e)
	}
	now := time.Now().UTC()
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointSuspendResidueDisposalScope, hash, r.NodeID, src.NodeGenerationSHA256, o.OperationID, now); e != nil || g.Payload.ExpiresAt.Sub(g.Payload.IssuedAt) > 30*time.Second {
		t.Fatal("grant binding", e)
	}
	for _, scope := range []string{executiongrant.CheckpointSuspendScope, executiongrant.CheckpointSuspendAbortScope, executiongrant.CheckpointSuspendRecoveryProbeScope} {
		if executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, scope, hash, r.NodeID, src.NodeGenerationSHA256, o.OperationID, now) == nil {
			t.Fatal("disposal grant authorizes", scope)
		}
	}

	// Completion: exactly once, every hold kept.
	receipt := disposalResultFor(o.Command, time.Now())
	if _, _, e = s.CompleteCheckpointSuspendResidueDisposal(ctx, other, receipt); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node completed", e)
	}
	foreign := receipt
	foreign.Removed = foreign.Removed[:1]
	if _, _, e = s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, foreign); !errors.Is(e, ErrInvalid) {
		t.Fatal("partial receipt", e)
	}
	done := checkpointReleaseCommit(t, ctx, s, inject, o.OperationID, func(store *Store) (SuspendResidueDisposalOperation, bool, error) {
		return store.CompleteCheckpointSuspendResidueDisposal(ctx, cert, receipt)
	})
	if !sameCheckpointJSON(done.Receipt, receipt) || done.CompletedAt == nil {
		t.Fatal("confirmed disposal receipt changed")
	}
	if again, replay, e := s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, receipt); e != nil || !replay || again.Receipt == nil {
		t.Fatal("complete replay", replay, e)
	}
	later := receipt
	later.CompletedAt = later.CompletedAt.Add(time.Second)
	if _, _, e = s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, later); !errors.Is(e, ErrConflict) {
		t.Fatal("a second, different receipt", e)
	}
	if after := suspendDisposalHolds(t, db, ctx, r); after != holds {
		t.Fatalf("the disposal released a hold or moved the machine:\n%s\n%s", holds, after)
	}
	var state, disposalStatus, suspendStatus, reason string
	if e = db.QueryRowContext(ctx, `SELECT c.state,(SELECT status FROM operations WHERE id=$2),(SELECT status FROM operations WHERE id=$3),(SELECT observed_state->>'reason' FROM operations WHERE id=$3) FROM machine_checkpoints c WHERE c.id=$1`, r.ID, o.OperationID, src.SuspendOperationID).Scan(&state, &disposalStatus, &suspendStatus, &reason); e != nil || state != "suspend_disposed" || disposalStatus != "succeeded" || suspendStatus != "failed" || reason != "suspend_residue_disposed" {
		t.Fatal("settled", state, disposalStatus, suspendStatus, reason, e)
	}
	if _, e = s.AuthorizeCheckpointSuspendResidueDisposal(ctx, cert, o.OperationID, hash); !errors.Is(e, ErrConflict) {
		t.Fatal("grant after the receipt", e)
	}
	if next, e := s.NextCheckpointSuspendResidueDisposal(ctx, cert); e != nil || next != nil {
		t.Fatal("settled disposal still delivered", e)
	}

	// Q6: nothing but the delete leaves service.
	if _, _, e = s.Start(ctx, "operator", execProject, r.MachineID, "start"); e == nil {
		t.Fatal("start of a disposed machine")
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, r.MachineID, "resume"); e == nil {
		t.Fatal("resume of a disposed machine")
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, r.MachineID, "suspend"); e == nil {
		t.Fatal("suspend of a disposed machine")
	}
	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, r.MachineID, "checkpoint-delete"); e == nil {
		t.Fatal("checkpoint delete of a disposed machine")
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, r.MachineID, "stop"); e == nil {
		t.Fatal("stop of a disposed machine")
	}

	// The ordinary delete, by a project writer, releases both holds at its
	// completion.
	d, _, e := s.Delete(ctx, "operator", execProject, r.MachineID, "delete")
	if e != nil || d.CreateOperationID != c.OperationID {
		t.Fatal("delete", e)
	}
	var stops int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_stops WHERE machine_id=$1`, r.MachineID).Scan(&stops); e != nil || stops != 0 {
		t.Fatal("the delete of a lost owner admitted a stop", stops, e)
	}
	if _, e = s.AuthorizeDelete(ctx, other, c.OperationID, c.SHA256()); e == nil {
		t.Fatal("other node authorized the delete")
	}
	if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("authorize delete", e)
	}
	early := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.OperationID, CommandSHA256: c.SHA256(), DeleteOperationID: d.OperationID, ProfileSHA256: src.ProfileSHA256, DeletedAt: receipt.CompletedAt.Add(-time.Second), RuntimeStopped: true, DisksRemoved: true}
	if _, _, e = s.CompleteDelete(ctx, cert, early); !errors.Is(e, ErrConflict) {
		t.Fatal("delete receipt before the disposal", e)
	}
	wrong := early
	wrong.DeletedAt, wrong.ProfileSHA256 = receipt.CompletedAt.Add(time.Millisecond), strings.Repeat("f", 64)
	if _, _, e = s.CompleteDelete(ctx, cert, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("delete receipt of another profile", e)
	}
	deleted := early
	deleted.DeletedAt = receipt.CompletedAt.Add(time.Millisecond)
	completion, _, e := s.CompleteDelete(ctx, cert, deleted)
	if e != nil || completion.ObservedState != "deleted" || !completion.ResourcesReleased {
		t.Fatal("complete delete", e)
	}
	var kind, observed string
	var machineHeld bool
	if e = db.QueryRowContext(ctx, `SELECT v.release_receipt->>'kind',(SELECT observed_state FROM machines WHERE id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$2 AND released_at IS NULL) FROM machine_checkpoint_reservations v WHERE v.checkpoint_id=$1 AND v.released_at IS NOT NULL`, r.ID, r.MachineID).Scan(&kind, &observed, &machineHeld); e != nil || kind != "checkpoint_suspend_residue_disposal" || observed != "deleted" || machineHeld {
		t.Fatal("holds after the delete", kind, observed, machineHeld, e)
	}
	if _, again, e := s.CompleteDelete(ctx, cert, deleted); e != nil || !again {
		t.Fatal("delete replay", e)
	}
}

// The schema keeps the disposal: suspend_disposed needs its completed
// disposal row; the row and its receipt never change, are never deleted or
// truncated; a disposed suspend never leaves the state.
func TestCheckpointSuspendResidueDisposalSchema(t *testing.T) {
	s, db, ctx, cert, _, r, _ := heldR4Checkpoint(t)
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_disposed' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("disposed without its disposal")
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	o, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "schema")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_disposed' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("disposed without the receipt")
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_suspend_residue_disposals SET issuer_id='operator' WHERE operation_id=$1`, o.OperationID); e == nil {
		t.Fatal("issuer changed")
	}
	receipt := disposalResultFor(o.Command, time.Now())
	if _, _, e = s.CompleteCheckpointSuspendResidueDisposal(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(receipt)
	for name, q := range map[string]string{
		"receipt replaced": `UPDATE checkpoint_suspend_residue_disposals SET completed_at=completed_at+interval '1 second' WHERE operation_id=$1`,
		"receipt cleared":  `UPDATE checkpoint_suspend_residue_disposals SET receipt=NULL,receipt_sha256=NULL,completed_at=NULL WHERE operation_id=$1`,
		"row deleted":      `DELETE FROM checkpoint_suspend_residue_disposals WHERE operation_id=$1`,
	} {
		if _, e = db.ExecContext(ctx, q, o.OperationID); e == nil {
			t.Fatal(name)
		}
	}
	if _, e = db.ExecContext(ctx, `TRUNCATE checkpoint_suspend_residue_disposals CASCADE`); e == nil {
		t.Fatal("truncated")
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_recovery_required' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("a disposed suspend left its state")
	}
	_ = raw
}

// Admission needs the held owner_lost observation of the machine's source:
// an abortable observation, another class, a machine that moved on, or a
// released hold refuses.
func TestCheckpointSuspendResidueDisposalRequiresHeldR4(t *testing.T) {
	t.Run("abortable observation", func(t *testing.T) {
		s, db, ctx, cert, _, r, _ := suspendingCheckpoint(t)
		if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, suspendReport(r, "snapshot_create", "deadline_exceeded")); e != nil {
			t.Fatal(e)
		}
		disposalCapable(t, db, ctx, r)
		q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, suspendObservationFor(q, hostruntime.SuspendResiduePausedUnpublished)); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "r1"); !errors.Is(e, ErrConflict) {
			t.Fatal("disposal of an abortable suspend", e)
		}
	})
	t.Run("publication traced", func(t *testing.T) {
		s, db, ctx, cert, _, r, _ := suspendingCheckpoint(t)
		if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, suspendReport(r, "publish", "deadline_exceeded")); e != nil {
			t.Fatal(e)
		}
		disposalCapable(t, db, ctx, r)
		q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, suspendObservationFor(q, hostruntime.SuspendResiduePublicationTraced)); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "r2"); !errors.Is(e, ErrConflict) {
			t.Fatal("disposal of an R2 suspend (CKP-10's disposal)", e)
		}
	})
	t.Run("checkpoint hold released", func(t *testing.T) {
		s, db, ctx, _, _, r, _ := heldR4Checkpoint(t)
		if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
			t.Fatal(e)
		}
		if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt='{}'::jsonb WHERE checkpoint_id=$1`, r.ID); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.DisposeCheckpointSuspendResidue(ctx, "admin", execProject, r.MachineID, "released"); !errors.Is(e, ErrConflict) {
			t.Fatal("disposal without the checkpoint hold", e)
		}
	})
}

// disposalCapable makes the node advertise S2 and S5b and the platform
// operator a member of the project.
func disposalCapable(t *testing.T, db *sql.DB, ctx context.Context, r CheckpointOperation) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)||'{"checkpoint_suspend_recovery":1,"checkpoint_suspend_residue_disposal":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
}
