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

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// failedSuspendCheckpoint is suspendingCheckpoint with the node's typed
// failure recorded (S1) and the node advertising the S2 capability.
func failedSuspendCheckpoint(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, CheckpointOperation) {
	t.Helper()
	s, db, ctx, cert, _, r, _ := suspendingCheckpoint(t)
	if _, e := s.RecordCheckpointSuspendFailure(ctx, cert, suspendReport(r, "snapshot_create", "deadline_exceeded")); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)||'{"checkpoint_suspend_recovery":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, r
}

func suspendObservationFor(q hostruntime.SuspendRecoveryProbe, class hostruntime.SuspendResidueClass) hostruntime.SuspendRecoveryObservation {
	after := time.Second
	if w := q.ExpiresAt.Sub(q.IssuedAt) / 2; w < after {
		after = w
	}
	o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: class, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: q.IssuedAt.Add(after)}
	src := q.Suspend.Source
	runtime := checkpoint.RuntimeIdentity{OperationID: src.StartOperationID, CommandSHA256: src.StartCommandSHA256, HostBootID: q.Suspend.Compatibility.HostBootID, PID: 4242, StartTicks: 99, CgroupDevice: 1, CgroupInode: 2}
	switch class {
	case hostruntime.SuspendResiduePausedUnpublished:
		o.Runtime, o.VMState = &runtime, "Paused"
		o.Residue = []hostruntime.SuspendResidueObject{{Name: "jail/checkpoint-" + q.Suspend.CheckpointID + "-memory.bin", Device: 1, Inode: 7, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + q.Suspend.CheckpointID + "-state.bin", Device: 1, Inode: 8, Bytes: 14749}}
	case hostruntime.SuspendResidueRunningUnpublished:
		o.Runtime, o.VMState = &runtime, "Running"
	case hostruntime.SuspendResiduePublicationTraced:
		o.Store.Stage = true
	}
	return o
}

func suspendRecoveryColumns(t *testing.T, db *sql.DB, ctx context.Context, id string) (state, observed string) {
	t.Helper()
	if e := db.QueryRowContext(ctx, `SELECT c.state,m.observed_state FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id WHERE c.id=$1`, id).Scan(&state, &observed); e != nil {
		t.Fatal(e)
	}
	return state, observed
}

// CKP-105 follow-up S2 on PostgreSQL: the probe is issued only for the
// node's own suspend with a recorded typed failure, to a node advertising
// the capability, with a grant bound to the challenge digest, the node, the
// suspend's node generation and the suspend operation. An unexpired probe is
// returned again. An abortable observation (R1) is recorded and changes
// nothing else; it stands for SuspendRecoveryReprobeAfter. A held one (R4)
// moves the checkpoint to suspend_recovery_required and the machine to
// recovery_required in one transaction, keeps every hold and the operation,
// stops delivery, keeps the machine busy, and is immutable for any writer.
func TestCheckpointSuspendRecoveryProbeAndObservation(t *testing.T) {
	s, db, ctx, cert, r := failedSuspendCheckpoint(t)
	hash := r.SuspendCommand.SHA256()
	src := r.SuspendCommand.Source
	other := crossNodeCert(t, db, ctx)

	// Capability and failure are both required.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities-'checkpoint_suspend_recovery' WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash); !errors.Is(e, ErrConflict) {
		t.Fatal("probe without the capability", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_suspend_recovery":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	{
		s2, _, ctx2, cert2, _, r2, _ := suspendingCheckpoint(t)
		if _, e := s2.db.ExecContext(ctx2, `UPDATE nodes SET capabilities=COALESCE(capabilities,'{}'::jsonb)||'{"checkpoint_suspend_recovery":1}'::jsonb WHERE id=$1`, r2.NodeID); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s2.CheckpointSuspendRecoveryProbe(ctx2, cert2, r2.ID, r2.SuspendCommand.SHA256()); !errors.Is(e, ErrConflict) {
			t.Fatal("probe without a recorded failure", e)
		}
	}
	// Binding: the stored command, the node.
	if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, strings.Repeat("0", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("other command", e)
	}
	if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, other, r.ID, hash); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node", e)
	}
	before := suspendLifecycle(t, db, ctx, r.ID)
	q, g, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash)
	if e != nil || !q.ValidAt(time.Now().UTC()) || !sameCheckpointJSON(q.Suspend, r.SuspendCommand) {
		t.Fatal("probe", e)
	}
	now := time.Now().UTC()
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointSuspendRecoveryProbeScope, q.SHA256(), r.NodeID, src.NodeGenerationSHA256, src.SuspendOperationID, now); e != nil || g.Payload.ExpiresAt.After(q.ExpiresAt) {
		t.Fatal("grant binding", e)
	}
	if executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointSuspendScope, hash, r.NodeID, src.NodeGenerationSHA256, src.SuspendOperationID, now) == nil {
		t.Fatal("probe grant authorizes the suspend")
	}
	if again, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash); e != nil || again.SHA256() != q.SHA256() {
		t.Fatal("an unexpired probe is not returned again", e)
	}

	// R1: recorded; nothing else changes; replay; a second observation of
	// the same probe is refused; another node is refused.
	r1 := suspendObservationFor(q, hostruntime.SuspendResiduePausedUnpublished)
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, other, r1); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node observed", e)
	}
	if got, replay, e := s.ObserveCheckpointSuspendRecovery(ctx, cert, r1); e != nil || replay || !sameCheckpointJSON(got, r1) {
		t.Fatal("R1", replay, e)
	}
	if _, replay, e := s.ObserveCheckpointSuspendRecovery(ctx, cert, r1); e != nil || !replay {
		t.Fatal("R1 replay", replay, e)
	}
	r0 := suspendObservationFor(q, hostruntime.SuspendResidueRunningUnpublished)
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, r0); !errors.Is(e, ErrConflict) {
		t.Fatal("second observation of one probe", e)
	}
	if after := suspendLifecycle(t, db, ctx, r.ID); after != before {
		t.Fatalf("an abortable observation changed lifecycle state:\n%s\n%s", before, after)
	}
	if v, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, r.ID)); e != nil || v.SuspendObservation == nil || v.SuspendObservation.Class != "paused_unpublished" {
		t.Fatal("tenant view", v.SuspendObservation, e)
	}
	// It stands: no new probe until SuspendRecoveryReprobeAfter.
	if _, _, e = s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash); !errors.Is(e, ErrConflict) {
		t.Fatal("re-probe before the interval", e)
	}
	// After the interval (shortened here) a new probe is issued.
	suspendRecoveryReprobeAfter = 1500 * time.Millisecond
	t.Cleanup(func() { suspendRecoveryReprobeAfter = SuspendRecoveryReprobeAfter })
	time.Sleep(time.Until(r1.ObservedAt.Add(suspendRecoveryReprobeAfter + 100*time.Millisecond)))
	rawObservation, _ := json.Marshal(r1)
	q2, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash)
	if e != nil || q2.ChallengeID == q.ChallengeID {
		t.Fatal("re-probe after the interval", e)
	}
	// An observation of a superseded probe is refused.
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, r0); !errors.Is(e, ErrConflict) {
		t.Fatal("observation of a superseded probe", e)
	}

	// R4: held, in one transaction.
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, r.MachineID).Scan(&revision); e != nil {
		t.Fatal(e)
	}
	var holdsBefore string
	if e = db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT (SELECT row_to_json(r) FROM machine_checkpoint_reservations r WHERE r.checkpoint_id=$1) a,(SELECT row_to_json(r) FROM machine_reservations r WHERE r.machine_id=$2) b,(SELECT status FROM operations WHERE id=$3) c) x`, r.ID, r.MachineID, src.SuspendOperationID).Scan(&holdsBefore); e != nil {
		t.Fatal(e)
	}
	r4 := suspendObservationFor(q2, hostruntime.SuspendResidueOwnerLost)
	if _, replay, e := s.ObserveCheckpointSuspendRecovery(ctx, cert, r4); e != nil || replay {
		t.Fatal("R4", e)
	}
	if state, observed := suspendRecoveryColumns(t, db, ctx, r.ID); state != "suspend_recovery_required" || observed != "recovery_required" {
		t.Fatal("R4 state", state, observed)
	}
	var revisionAfter int64
	var holdsAfter string
	if e = db.QueryRowContext(ctx, `SELECT observed_revision FROM machines WHERE id=$1`, r.MachineID).Scan(&revisionAfter); e != nil || revisionAfter != revision+1 {
		t.Fatal("observed revision", revision, revisionAfter, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT row_to_json(x)::text FROM (SELECT (SELECT row_to_json(r) FROM machine_checkpoint_reservations r WHERE r.checkpoint_id=$1) a,(SELECT row_to_json(r) FROM machine_reservations r WHERE r.machine_id=$2) b,(SELECT status FROM operations WHERE id=$3) c) x`, r.ID, r.MachineID, src.SuspendOperationID).Scan(&holdsAfter); e != nil || holdsAfter != holdsBefore {
		t.Fatalf("holds or the suspend operation changed:\n%s\n%s", holdsBefore, holdsAfter)
	}
	var payload, class string
	if e = db.QueryRowContext(ctx, `SELECT payload::text,payload->>'class' FROM outbox_events WHERE event_type='machine.runtime_observed' AND operation_revision=$1 ORDER BY created_at DESC LIMIT 1`, revision+1).Scan(&payload, &class); e != nil || class != "owner_lost" || strings.Contains(payload, "residue") || strings.Contains(payload, "runtime") || strings.Contains(payload, "store") {
		t.Fatal("observation event", payload, e)
	}
	if _, replay, e := s.ObserveCheckpointSuspendRecovery(ctx, cert, r4); e != nil || !replay {
		t.Fatal("held replay", replay, e)
	}
	if _, _, e = s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash); !errors.Is(e, ErrConflict) {
		t.Fatal("probe of a held checkpoint", e)
	}
	if next, e := s.NextCheckpoint(ctx, cert); e != nil || next != nil {
		t.Fatal("held checkpoint still delivered", next, e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, r.MachineID, "again"); e == nil {
		t.Fatal("a held machine admitted another suspend")
	}
	if got, found, e := s.CheckpointSuspendRecoveryRecord(ctx, r.ID); e != nil || !found || !sameCheckpointJSON(got, r4) {
		t.Fatal("operator record", found, e)
	}
	// Immutable for any writer.
	for name, q := range map[string]string{
		"observation": `UPDATE machine_checkpoints SET suspend_observation=$2 WHERE id=$1`,
		"probe":       `UPDATE machine_checkpoints SET suspend_probe=$2 WHERE id=$1`,
	} {
		if _, e = db.ExecContext(ctx, q, r.ID, string(rawObservation)); e == nil {
			t.Fatal(name, "of a held observation changed")
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_observation=NULL WHERE id=$1`, r.ID); e == nil {
		t.Fatal("held observation cleared")
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspending',suspend_observation=$2 WHERE id=$1`, r.ID, string(rawObservation)); e == nil {
		t.Fatal("held observation replaced with the state")
	}
}

// The schema refuses suspend_recovery_required without a held observation
// and an observation without a probe, for any writer.
func TestCheckpointSuspendRecoverySchemaPairs(t *testing.T) {
	s, db, ctx, cert, r := failedSuspendCheckpoint(t)
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_recovery_required' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("held state without an observation")
	}
	q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r1, _ := json.Marshal(suspendObservationFor(q, hostruntime.SuspendResiduePausedUnpublished))
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_recovery_required',suspend_observation=$2 WHERE id=$1`, r.ID, string(r1)); e == nil {
		t.Fatal("held state with an abortable observation")
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_probe=NULL WHERE id=$1`, r.ID); e == nil {
		t.Fatal("probe cleared")
	}
	// The probe needs the recorded failure (a fresh checkpoint has none).
	s2, db2, ctx2, _, _, r2, _ := suspendingCheckpoint(t)
	_ = s2
	raw, _ := json.Marshal(q)
	if _, e = db2.ExecContext(ctx2, `UPDATE machine_checkpoints SET suspend_probe=$2 WHERE id=$1`, r2.ID, string(raw)); e == nil {
		t.Fatal("probe without a failure")
	}
}

// A stale observation (its probe expired before the CP saw it) is refused
// and changes nothing.
func TestCheckpointSuspendRecoveryStaleObservation(t *testing.T) {
	s, db, ctx, cert, r := failedSuspendCheckpoint(t)
	q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	// A probe that expired before its observation reached the CP.
	stale := q
	stale.IssuedAt = q.Suspend.IssuedAt
	stale.ExpiresAt = stale.IssuedAt.Add(time.Second)
	time.Sleep(time.Until(stale.ExpiresAt.Add(100 * time.Millisecond)))
	raw, _ := json.Marshal(stale)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_probe=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		t.Fatal(e)
	}
	before := suspendLifecycle(t, db, ctx, r.ID)
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, suspendObservationFor(stale, hostruntime.SuspendResidueOwnerLost)); !errors.Is(e, ErrConflict) {
		t.Fatal("stale observation", e)
	}
	if after := suspendLifecycle(t, db, ctx, r.ID); after != before {
		t.Fatal("stale observation changed state")
	}
	// The expired probe is replaced by the next request.
	if q2, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256()); e != nil || q2.ChallengeID == stale.ChallengeID {
		t.Fatal("expired probe not replaced", e)
	}
}

// Review (rv964): a probe needs the machine to still be the suspend's source
// with desired suspended and both holds in place; an observation stamped in
// the future is refused; the held state never carries a suspend receipt.
func TestCheckpointSuspendRecoveryRequiresSourceHoldsAndPresentTime(t *testing.T) {
	t.Run("checkpoint reservation released", func(t *testing.T) {
		s, db, ctx, cert, r := failedSuspendCheckpoint(t)
		if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt='{}'::jsonb WHERE checkpoint_id=$1`, r.ID); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256()); !errors.Is(e, ErrConflict) {
			t.Fatal("probe without the checkpoint hold", e)
		}
	})
	t.Run("desired state changed", func(t *testing.T) {
		s, db, ctx, cert, r := failedSuspendCheckpoint(t)
		if _, e := db.ExecContext(ctx, `UPDATE machines SET desired_state='running' WHERE id=$1`, r.MachineID); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256()); !errors.Is(e, ErrConflict) {
			t.Fatal("probe of a machine no longer desired suspended", e)
		}
	})
	t.Run("future observation", func(t *testing.T) {
		s, db, ctx, cert, r := failedSuspendCheckpoint(t)
		q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		before := suspendLifecycle(t, db, ctx, r.ID)
		o := suspendObservationFor(q, hostruntime.SuspendResidueOwnerLost)
		o.ObservedAt = q.ExpiresAt.Add(-time.Second)
		if !o.ValidFor(q) || o.ObservedAt.Before(time.Now().Add(20*time.Second)) {
			t.Fatal("fixture")
		}
		if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, o); !errors.Is(e, ErrConflict) {
			t.Fatal("observation from the future", e)
		}
		if after := suspendLifecycle(t, db, ctx, r.ID); after != before {
			t.Fatal("future observation changed state")
		}
	})
	t.Run("held state with a receipt", func(t *testing.T) {
		s, db, ctx, cert, r := failedSuspendCheckpoint(t)
		q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		r4, _ := json.Marshal(suspendObservationFor(q, hostruntime.SuspendResidueOwnerLost))
		_, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_recovery_required',suspend_observation=$2,suspend_receipt='{}'::jsonb WHERE id=$1`, r.ID, string(r4))
		if e == nil || !strings.Contains(e.Error(), "machine_checkpoint_suspend_recovery_required") {
			t.Fatal("held state with a suspend receipt", e)
		}
	})
}
