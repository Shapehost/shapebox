//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// observedFailedSuspend is failedSuspendCheckpoint with a recorded abortable
// observation of class and the node advertising the S4 capability. The
// abort is enabled.
func observedFailedSuspend(t *testing.T, class hostruntime.SuspendResidueClass) (*Store, *sql.DB, context.Context, *x509.Certificate, CheckpointOperation, hostruntime.SuspendRecoveryObservation) {
	t.Helper()
	s, db, ctx, cert, r := failedSuspendCheckpoint(t)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_suspend_abort":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	o := suspendObservationFor(q, class)
	if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, o); e != nil {
		t.Fatal(e)
	}
	s.SetCheckpointSuspendAbort(true)
	return s, db, ctx, cert, r, o
}

// suspendAbortReceipt is the helper receipt of c as S3 writes it.
func suspendAbortReceipt(c hostruntime.SuspendAbortCommand) hostruntime.SuspendAbortResult {
	o := c.Observation
	r := hostruntime.SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: o.Class, Runtime: *o.Runtime, Removed: append([]hostruntime.SuspendResidueObject{}, o.Residue...), ClockSync: hostruntime.SuspendAbortClockNotNeeded, CompletedAt: c.IssuedAt}
	if o.Class == hostruntime.SuspendResiduePausedUnpublished {
		sent := c.IssuedAt
		r.ResumeSentAt, r.ClockSync = &sent, hostruntime.SuspendAbortClockSynced
	}
	return r
}

func suspendAbortRefusalOf(err error) string {
	var refusal *SuspendAbortRefusal
	if errors.As(err, &refusal) {
		return refusal.Reason
	}
	return ""
}

func operationRow(t *testing.T, db *sql.DB, ctx context.Context, id string) (status, observed string) {
	t.Helper()
	var raw sql.NullString
	if e := db.QueryRowContext(ctx, `SELECT status,observed_state::text FROM operations WHERE id=$1`, id).Scan(&status, &raw); e != nil {
		t.Fatal(e)
	}
	return status, raw.String
}

// CKP-105 follow-up S4 on PostgreSQL, end to end: the abort is refused while
// disabled, to a viewer, to a platform administrator who is not a project
// member, and for a node without the capability, with nothing written. A
// project writer admits it once (operation, command embedding the
// observation, audit event); the same key replays. It is handed out only to
// the capable node while enabled. The grant binds the abort scope, the
// command digest, the node, the suspend's node generation and the abort
// operation, and is refused to another node, after a node generation change
// and while disabled. The receipt settles it once: the suspend operation
// fails with the tenant-visible reason and no host detail, the abort
// operation succeeds, the machine is desired and observed running, the
// checkpoint reservation is released once with its proof and the machine
// reservation stays. A different receipt conflicts. The tenant view drops
// the command and receipt. The settled columns are immutable.
func TestCheckpointSuspendAbortEndToEnd(t *testing.T) {
	testCheckpointSuspendAbort(t, false)
}

func TestCheckpointSuspendAbortCommitFailure(t *testing.T) {
	testCheckpointSuspendAbort(t, true)
}

func testCheckpointSuspendAbort(t *testing.T, inject bool) {
	s, db, ctx, cert, r, o := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
	other := crossNodeCert(t, db, ctx)
	src := r.SuspendCommand.Source
	var operationsBefore int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&operationsBefore); e != nil {
		t.Fatal(e)
	}
	before := suspendLifecycle(t, db, ctx, r.ID)

	s.SetCheckpointSuspendAbort(false)
	if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); suspendAbortRefusalOf(e) != SuspendAbortDisabled {
		t.Fatal("disabled abort admitted", e)
	}
	s.SetCheckpointSuspendAbort(true)
	for _, actor := range []string{"viewer", "admin"} {
		if _, _, e := s.AbortCheckpointSuspend(ctx, actor, execProject, r.MachineID, "abort-"+actor); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(actor, "admitted the abort", e)
		}
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities-'checkpoint_suspend_abort' WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); suspendAbortRefusalOf(e) != SuspendAbortNodeUnsupported {
		t.Fatal("abort admitted for a node that cannot deliver it", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_suspend_abort":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
		t.Fatal(e)
	}
	var operationsAfter int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&operationsAfter); e != nil || operationsAfter != operationsBefore || suspendLifecycle(t, db, ctx, r.ID) != before {
		t.Fatal("a refused admission wrote something", operationsBefore, operationsAfter, e)
	}

	a, replay, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	if e != nil || replay || a.State != "suspend_aborting" || a.SuspendAbortCommand == nil || !sameCheckpointJSON(a.SuspendAbortCommand.Observation, o) || a.SuspendAbort == nil || a.SuspendAbort.Outcome != "aborting" {
		t.Fatal("admission", replay, e)
	}
	c := *a.SuspendAbortCommand
	if status, _ := operationRow(t, db, ctx, c.OperationID); status != "pending" {
		t.Fatal("abort operation", status)
	}
	if ev := wantAudit(t, ctx, db, "checkpoint.suspend.abort", "operator", execProject, r.MachineID, c.OperationID); ev.Outcome != "accepted" {
		t.Fatal("audit", ev)
	}
	if again, replay, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); e != nil || !replay || again.SuspendAbortCommand == nil || again.SuspendAbortCommand.OperationID != c.OperationID {
		t.Fatal("replay", replay, e)
	}
	if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort-2"); !errors.Is(e, ErrConflict) {
		t.Fatal("second abort admitted", e)
	}
	if _, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("probe while aborting", e)
	}

	// Delivery: only while enabled, only to the capable node.
	s.SetCheckpointSuspendAbort(false)
	if next, e := s.NextCheckpoint(ctx, cert); e != nil || next != nil {
		t.Fatal("handed out while disabled", next, e)
	}
	if _, e := s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, c.SHA256()); suspendAbortRefusalOf(e) != SuspendAbortDisabled {
		t.Fatal("grant signed while disabled", e)
	}
	s.SetCheckpointSuspendAbort(true)
	next, e := s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != r.ID || next.State != "suspend_aborting" || next.SuspendAbortCommand == nil || next.SuspendAbortCommand.SHA256() != c.SHA256() {
		t.Fatal("delivery", next, e)
	}

	// Grant.
	if _, e := s.AuthorizeCheckpointSuspendAbort(ctx, other, r.ID, c.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node authorized", e)
	}
	if _, e := s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, r.SuspendCommand.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("suspend digest authorized an abort", e)
	}
	var generation string
	if e = db.QueryRowContext(ctx, `SELECT reported_generation FROM nodes WHERE id=$1`, r.NodeID).Scan(&generation); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, r.NodeID, strings.Repeat("9", 64)); e != nil {
		t.Fatal(e)
	}
	if _, e := s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, c.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("grant after a node generation change", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, r.NodeID, generation); e != nil {
		t.Fatal(e)
	}
	g, e := s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, c.SHA256())
	if e != nil {
		t.Fatal("grant", e)
	}
	now := time.Now().UTC()
	if e = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointSuspendAbortScope, c.SHA256(), r.NodeID, src.NodeGenerationSHA256, c.OperationID, now); e != nil || g.Payload.ExpiresAt.Sub(g.Payload.IssuedAt) > 30*time.Second {
		t.Fatal("grant binding", e)
	}
	for scope, op := range map[string]string{executiongrant.CheckpointSuspendScope: src.SuspendOperationID, executiongrant.CheckpointSuspendRecoveryProbeScope: src.SuspendOperationID} {
		if executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, scope, c.SHA256(), r.NodeID, src.NodeGenerationSHA256, op, now) == nil {
			t.Fatal("abort grant authorizes", scope)
		}
	}

	// Completion.
	receipt := suspendAbortReceipt(c)
	if _, _, e := s.CompleteCheckpointSuspendAbort(ctx, other, receipt); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node completed", e)
	}
	var revisions [2]int64
	if e = db.QueryRowContext(ctx, `SELECT desired_revision,observed_revision FROM machines WHERE id=$1`, r.MachineID).Scan(&revisions[0], &revisions[1]); e != nil {
		t.Fatal(e)
	}
	done := checkpointReleaseCommit(t, ctx, s, inject, receipt.Command.OperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteCheckpointSuspendAbort(ctx, cert, receipt)
	})
	if !sameCheckpointJSON(done.SuspendAbortReceipt, receipt) || done.State != "suspend_aborted" || done.SuspendAbort == nil || done.SuspendAbort.Outcome != "aborted" || done.SuspendAbort.Reason == nil {
		t.Fatal("unexpected suspend abort result")
	}
	var desired, observed string
	var dRev, oRev int64
	var fresh, machineHeld bool
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state,desired_revision,observed_revision,observed_at>clock_timestamp()-interval '1 minute',EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL) FROM machines WHERE id=$1`, r.MachineID).Scan(&desired, &observed, &dRev, &oRev, &fresh, &machineHeld); e != nil {
		t.Fatal(e)
	}
	if desired != "running" || observed != "running" || dRev != revisions[0]+1 || oRev != revisions[1]+1 || !fresh || !machineHeld {
		t.Fatal("machine after abort", desired, observed, dRev, oRev, fresh, machineHeld)
	}
	var kind string
	if e = db.QueryRowContext(ctx, `SELECT release_receipt->>'kind' FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NOT NULL`, r.ID).Scan(&kind); e != nil || kind != "checkpoint_suspend_abort" {
		t.Fatal("checkpoint reservation", kind, e)
	}
	status, reason := operationRow(t, db, ctx, src.SuspendOperationID)
	if status != "failed" {
		t.Fatal("suspend operation", status)
	}
	var visible CheckpointSuspendAbortReason
	if json.Unmarshal([]byte(reason), &visible) != nil || visible.Reason != SuspendAbortReason || visible.Stage != "snapshot_create" || visible.Class != "deadline_exceeded" || !visible.GuestPaused || visible.PausedAtMostSeconds <= 0 || visible.ClockSync != hostruntime.SuspendAbortClockSynced || visible.CheckpointID != r.ID {
		t.Fatal("tenant-visible reason", reason)
	}
	for _, detail := range []string{"residue", "runtime", "pid", "inode", "host_boot_id", "errno", "ETIMEDOUT", "message", "jail/", "start_ticks", "4242", "vm_state", o.Runtime.HostBootID} {
		if strings.Contains(reason, detail) {
			t.Fatal("host detail in the tenant-visible reason", detail, reason)
		}
	}
	if status, _ := operationRow(t, db, ctx, c.OperationID); status != "succeeded" {
		t.Fatal("abort operation", status)
	}
	var completions int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='checkpoint.suspend.abort' AND actor_kind='node' AND operation_id=$1 AND outcome='succeeded'`, c.OperationID).Scan(&completions); e != nil || completions != 1 {
		t.Fatal("completion audit", completions, e)
	}
	auditChainVerifies(t, ctx, db)
	if _, replay, e := s.CompleteCheckpointSuspendAbort(ctx, cert, receipt); e != nil || !replay {
		t.Fatal("receipt replay", replay, e)
	}
	differing := receipt
	differing.ClockSync = hostruntime.SuspendAbortClockFailed
	if _, _, e := s.CompleteCheckpointSuspendAbort(ctx, cert, differing); !errors.Is(e, ErrConflict) {
		t.Fatal("a different receipt", e)
	}
	if _, _, e := s.RefuseCheckpointSuspendAbort(ctx, cert, SuspendAbortRefusalReport{Version: 1, CheckpointID: r.ID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Refusal: SuspendAbortRefusedOwnerLost}); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal after the receipt", e)
	}
	if n, e := s.NextCheckpoint(ctx, cert); e != nil || n != nil {
		t.Fatal("settled abort still delivered", n, e)
	}

	// Tenant view: summary only.
	view, e := s.GetCheckpoint(ctx, "operator", execProject, r.ID)
	if e != nil || view.SuspendAbortCommand != nil || view.SuspendAbortReceipt != nil || view.SuspendAbort == nil || view.SuspendAbort.Reason == nil {
		t.Fatal("tenant view", e)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "suspend_abort_command") || strings.Contains(string(raw), "suspend_abort_receipt") || strings.Contains(string(raw), "residue") || strings.Contains(string(raw), "start_ticks") || strings.Contains(string(raw), "vm_state") {
		t.Fatal("host detail in the tenant view", string(raw))
	}

	// Immutable for any writer.
	for name, q := range map[string]string{
		"receipt cleared":  `UPDATE machine_checkpoints SET suspend_abort_receipt=NULL WHERE id=$1`,
		"command replaced": `UPDATE machine_checkpoints SET suspend_abort_command=suspend_abort_command||'{"version":2}'::jsonb WHERE id=$1`,
		"state reopened":   `UPDATE machine_checkpoints SET state='suspending' WHERE id=$1`,
		"refusal added":    `UPDATE machine_checkpoints SET suspend_abort_refusal='owner_lost',suspend_abort_refused_at=clock_timestamp() WHERE id=$1`,
	} {
		if _, e = db.ExecContext(ctx, q, r.ID); e == nil {
			t.Fatal(name)
		}
	}

	// Q5: the tenant re-issues the suspend; the machine can take a new
	// checkpoint (the aborted one left machine_checkpoint_active).
	again, _, e := s.Suspend(ctx, "operator", execProject, r.MachineID, "suspend-again")
	if e != nil || again.ID == r.ID || again.State != "discovering" {
		t.Fatal("tenant re-suspend", e)
	}
}

// A running-unpublished (R0) observation aborts without a resume: the
// reason says the guest was never paused.
func TestCheckpointSuspendAbortRunningUnpublished(t *testing.T) {
	s, db, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResidueRunningUnpublished)
	a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteCheckpointSuspendAbort(ctx, cert, suspendAbortReceipt(*a.SuspendAbortCommand)); e != nil {
		t.Fatal(e)
	}
	_, reason := operationRow(t, db, ctx, r.SuspendCommand.Source.SuspendOperationID)
	var visible CheckpointSuspendAbortReason
	if json.Unmarshal([]byte(reason), &visible) != nil || visible.GuestPaused || visible.PausedAtMostSeconds != 0 || visible.ClockSync != hostruntime.SuspendAbortClockNotNeeded {
		t.Fatal("R0 reason", reason)
	}
}

// A typed helper refusal holds the checkpoint: suspend_recovery_required,
// machine recovery_required, the abort operation failed with the class,
// every hold and the suspend operation unchanged. An identical report
// replays, another conflicts, and no receipt is accepted afterwards.
func TestCheckpointSuspendAbortRefusalHolds(t *testing.T) {
	s, db, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
	other := crossNodeCert(t, db, ctx)
	a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	c := *a.SuspendAbortCommand
	report := SuspendAbortRefusalReport{Version: 1, CheckpointID: r.ID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Refusal: SuspendAbortRefusedOwnerLost}
	var holdsBefore string
	holds := `SELECT row_to_json(x)::text FROM (SELECT (SELECT row_to_json(r) FROM machine_checkpoint_reservations r WHERE r.checkpoint_id=$1) a,(SELECT row_to_json(r) FROM machine_reservations r WHERE r.machine_id=$2) b,(SELECT status FROM operations WHERE id=$3) c,(SELECT desired_state FROM machines WHERE id=$2) d) x`
	if e = db.QueryRowContext(ctx, holds, r.ID, r.MachineID, r.SuspendCommand.Source.SuspendOperationID).Scan(&holdsBefore); e != nil {
		t.Fatal(e)
	}
	bad := report
	bad.Refusal = "undecided"
	if _, _, e = s.RefuseCheckpointSuspendAbort(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("non-final refusal recorded", e)
	}
	if _, _, e = s.RefuseCheckpointSuspendAbort(ctx, other, report); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node refused", e)
	}
	// Review of #990: a report naming the abort operation but another
	// command digest is not this command's refusal.
	foreign := report
	foreign.CommandSHA256 = r.SuspendCommand.SHA256()
	if _, _, e = s.RefuseCheckpointSuspendAbort(ctx, cert, foreign); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal of another command", e)
	}
	got, replay, e := s.RefuseCheckpointSuspendAbort(ctx, cert, report)
	if e != nil || replay || got.State != "suspend_recovery_required" || got.SuspendAbort == nil || got.SuspendAbort.Refusal != SuspendAbortRefusedOwnerLost {
		t.Fatal("refusal", replay, e)
	}
	if state, observed := suspendRecoveryColumns(t, db, ctx, r.ID); state != "suspend_recovery_required" || observed != "recovery_required" {
		t.Fatal("held", state, observed)
	}
	var holdsAfter string
	if e = db.QueryRowContext(ctx, holds, r.ID, r.MachineID, r.SuspendCommand.Source.SuspendOperationID).Scan(&holdsAfter); e != nil || holdsAfter != holdsBefore {
		t.Fatalf("holds changed:\n%s\n%s", holdsBefore, holdsAfter)
	}
	if status, observed := operationRow(t, db, ctx, c.OperationID); status != "failed" || !strings.Contains(observed, SuspendAbortRefusedOwnerLost) {
		t.Fatal("abort operation", status, observed)
	}
	if _, replay, e = s.RefuseCheckpointSuspendAbort(ctx, cert, report); e != nil || !replay {
		t.Fatal("refusal replay", replay, e)
	}
	report.Refusal = SuspendAbortRefusedTraced
	if _, _, e = s.RefuseCheckpointSuspendAbort(ctx, cert, report); !errors.Is(e, ErrConflict) {
		t.Fatal("a different refusal", e)
	}
	if _, _, e = s.CompleteCheckpointSuspendAbort(ctx, cert, suspendAbortReceipt(c)); !errors.Is(e, ErrConflict) {
		t.Fatal("receipt after a refusal", e)
	}
	if n, e := s.NextCheckpoint(ctx, cert); e != nil || n != nil {
		t.Fatal("held checkpoint delivered", n, e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, r.MachineID, "again"); e == nil {
		t.Fatal("a held machine admitted another suspend")
	}
}

// Races and competing writers (CKP-104 gate included): concurrent
// admissions admit exactly one; while aborting, delete, checkpoint delete,
// stop and a new suspend are refused; a revoked node is refused admission
// and its abort grant; an expired observation is refused with its reason.
func TestCheckpointSuspendAbortRaces(t *testing.T) {
	t.Run("concurrent admission", func(t *testing.T) {
		s, db, ctx, _, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, _, errs[i] = s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "race-"+string(rune('a'+i)))
			}(i)
		}
		wg.Wait()
		admitted := 0
		for _, e := range errs {
			if e == nil {
				admitted++
			} else if !errors.Is(e, ErrConflict) {
				t.Fatal(e)
			}
		}
		var operations int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action='machine.checkpoint.suspend_abort'`).Scan(&operations); e != nil || admitted != 1 || operations != 1 {
			t.Fatal("admitted", admitted, operations, e)
		}
	})
	t.Run("competing writers while aborting", func(t *testing.T) {
		s, _, ctx, _, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.Delete(ctx, "operator", execProject, r.MachineID, "delete"); !errors.Is(e, ErrConflict) {
			t.Fatal("delete while aborting", e)
		}
		if _, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, r.MachineID, "checkpoint-delete"); !errors.Is(e, ErrConflict) {
			t.Fatal("checkpoint delete while aborting", e)
		}
		if _, _, e := s.Stop(ctx, "operator", execProject, r.MachineID, "stop"); !errors.Is(e, ErrConflict) {
			t.Fatal("stop while aborting", e)
		}
		if _, _, e := s.Suspend(ctx, "operator", execProject, r.MachineID, "suspend"); !errors.Is(e, ErrConflict) {
			t.Fatal("suspend while aborting", e)
		}
	})
	t.Run("delete after the abort", func(t *testing.T) {
		s, _, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.CompleteCheckpointSuspendAbort(ctx, cert, suspendAbortReceipt(*a.SuspendAbortCommand)); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.Delete(ctx, "operator", execProject, r.MachineID, "delete"); e != nil {
			t.Fatal("delete after the abort", e)
		}
	})
	t.Run("revoked node", func(t *testing.T) {
		s, db, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1`, r.NodeID); e != nil {
			t.Fatal(e)
		}
		if _, e = s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, a.SuspendAbortCommand.SHA256()); e == nil {
			t.Fatal("grant on a revoked node")
		}
		if _, _, e = s.CompleteCheckpointSuspendAbort(ctx, cert, suspendAbortReceipt(*a.SuspendAbortCommand)); e == nil {
			t.Fatal("receipt from a revoked node")
		}
	})
	t.Run("admission on a revoked node", func(t *testing.T) {
		s, db, ctx, _, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1`, r.NodeID); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); !errors.Is(e, ErrConflict) {
			t.Fatal("admitted on a revoked node", e)
		}
	})
	t.Run("expired observation", func(t *testing.T) {
		s, _, ctx, _, r, o := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
		suspendAbortObservationLife = time.Second
		t.Cleanup(func() { suspendAbortObservationLife = hostruntime.SuspendAbortObservationLife })
		time.Sleep(time.Until(o.ObservedAt.Add(1500 * time.Millisecond)))
		if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); suspendAbortRefusalOf(e) != SuspendAbortObservationExpired {
			t.Fatal("expired observation admitted", e)
		}
	})
	t.Run("held observation", func(t *testing.T) {
		s, db, ctx, cert, r := failedSuspendCheckpoint(t)
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_suspend_abort":1}'::jsonb WHERE id=$1`, r.NodeID); e != nil {
			t.Fatal(e)
		}
		s.SetCheckpointSuspendAbort(true)
		if _, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); !errors.Is(e, ErrConflict) {
			t.Fatal("abort without an observation", e)
		}
		q, _, e := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, r.SuspendCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.ObserveCheckpointSuspendRecovery(ctx, cert, suspendObservationFor(q, hostruntime.SuspendResidueOwnerLost)); e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort"); !errors.Is(e, ErrConflict) {
			t.Fatal("abort of a held checkpoint", e)
		}
	})
}

// The schema refuses an abort command that does not embed the recorded
// observation, a settled state without its receipt, and an abort admitted
// from any state but suspending, for any writer.
func TestCheckpointSuspendAbortSchemaPairs(t *testing.T) {
	s, db, ctx, _, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_aborted' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("aborted without a receipt")
	}
	if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_aborting' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("aborting without a command")
	}
	a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_observation=suspend_observation||'{"vm_state":"Running"}'::jsonb WHERE id=$1`, r.ID); e == nil {
		t.Fatal("observation changed under its abort")
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspending' WHERE id=$1`, r.ID); e == nil {
		t.Fatal("abort left without a receipt or refusal")
	}
	_ = a
}

// Q5 end to end (review of #990): after a completed abort the tenant
// re-issues the suspend, which runs to its receipt on the same source; the
// checkpoint delete then pins only the new checkpoint (the aborted one
// published nothing), its cleanup receipt deletes the machine and releases
// every hold once, and the aborted checkpoint stays settled with the
// reservation release it already had.
func TestCheckpointSuspendAbortThenSuspendThenCheckpointDelete(t *testing.T) {
	s, db, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
	src := r.SuspendCommand.Source
	a, _, e := s.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteCheckpointSuspendAbort(ctx, cert, suspendAbortReceipt(*a.SuspendAbortCommand)); e != nil {
		t.Fatal(e)
	}
	abortRelease := func() string {
		t.Helper()
		var v string
		if e := db.QueryRowContext(ctx, `SELECT c.state||' '||(h.released_at IS NOT NULL)::text||' '||h.release_receipt::text FROM machine_checkpoints c JOIN machine_checkpoint_reservations h ON h.checkpoint_id=c.id WHERE c.id=$1`, r.ID).Scan(&v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	settled := abortRelease()
	if !strings.HasPrefix(settled, "suspend_aborted true ") || !strings.Contains(settled, "checkpoint_suspend_abort") {
		t.Fatal("aborted checkpoint", settled)
	}

	// The tenant's new suspend, to its receipt.
	again, _, e := s.Suspend(ctx, "operator", execProject, r.MachineID, "suspend-again")
	if e != nil || again.ID == r.ID {
		t.Fatal("re-suspend", e)
	}
	if again.Discovery.Source.StartOperationID != src.StartOperationID {
		t.Fatal("re-suspend source", again.Discovery)
	}
	if _, e = s.AuthorizeCheckpointDiscovery(ctx, cert, again.ID, again.Discovery.SHA256()); e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: again.Discovery, RequestSHA256: again.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: again.Discovery.Source.ProfileSHA256, GuestBootID: again.Discovery.Source.GuestBootID, ObservedAt: again.Discovery.IssuedAt}
	if again, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d); e != nil || again.State != "suspending" || again.SuspendCommand == nil {
		t.Fatal("re-suspend discovery", e)
	}
	if _, e = s.AuthorizeSuspend(ctx, cert, again.ID, again.SuspendCommand.SHA256()); e != nil {
		t.Fatal("re-suspend grant", e)
	}
	sc := *again.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: again.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: src.StartOperationID, CommandSHA256: src.StartCommandSHA256, HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal("re-suspend receipt", e)
	}
	if status, _ := operationRow(t, db, ctx, sc.Source.SuspendOperationID); status != "succeeded" {
		t.Fatal("re-suspend operation", status)
	}
	if status, _ := operationRow(t, db, ctx, src.SuspendOperationID); status != "failed" {
		t.Fatal("aborted suspend operation changed", status)
	}

	// Checkpoint delete: only the new checkpoint is pinned.
	del, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, r.MachineID, "checkpoint-delete")
	if e != nil || del.CleanupCommand == nil {
		t.Fatal("checkpoint delete", e)
	}
	cc := *del.CleanupCommand
	if len(cc.Checkpoints) != 1 || cc.Checkpoints[0].CheckpointID != again.ID || cc.Checkpoints[0].ManifestSHA256 != manifest.SHA256() {
		t.Fatal("cleanup pins", cc.Checkpoints)
	}
	if _, e = s.AuthorizeCheckpointCleanup(ctx, cert, del.ID, cc.SHA256()); e != nil {
		t.Fatal("cleanup grant", e)
	}
	receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, receipt); e != nil {
		t.Fatal("cleanup receipt", e)
	}
	checkpointDeletedMachine(t, ctx, db, r.MachineID, src.StartOperationID, cc.OperationID)
	var open int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL`, r.MachineID).Scan(&open); e != nil || open != 0 {
		t.Fatal("checkpoint holds left", open, e)
	}
	if after := abortRelease(); after != settled {
		t.Fatalf("aborted checkpoint changed by the cleanup:\n%s\n%s", settled, after)
	}
}
