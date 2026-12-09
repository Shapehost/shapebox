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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// revokedAdmissionTables are every table a checkpoint admission writes. A
// refused admission must leave all of them unchanged.
var revokedAdmissionTables = []string{
	"machines", "machine_reservations", "machine_idle_policies", "machine_incarnations",
	"machine_checkpoints", "machine_checkpoint_reservations", "machine_checkpoint_cold_recoveries",
	"checkpoint_resume_attempts", "checkpoint_resume_retirements", "checkpoint_resume_disposals",
	"checkpoint_ordinary_resume_recoveries", "checkpoint_ordinary_recovery_repairs",
	"checkpoint_ordinary_resume_disposals", "checkpoint_ordinary_disposal_repairs",
	"checkpoint_ordinary_resume_cleanups", "checkpoint_ordinary_cleanup_repairs",
	"checkpoint_transition_attempts", "checkpoint_transition_lifecycle", "checkpoint_transition_owner_observations",
}

// revokedAdmissionState is every row a checkpoint admission writes.
func revokedAdmissionState(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()
	q := `SELECT jsonb_build_array((SELECT count(*) FROM operations)`
	for _, table := range revokedAdmissionTables {
		q += `,(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM ` + table + ` t)`
	}
	var raw string
	if e := db.QueryRowContext(ctx, q+`)::text`).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// assertRevokedAdmission checks one checkpoint admission against CKP-104. A
// revoked node can deliver no receipt, so the admission must be refused with
// ErrConflict and write nothing:
//   - when the revoke committed before the request;
//   - when the revoke commits while the request waits for the node row, the
//     lock Revoke takes. A check made before that lock, or outside it, would
//     see the node live and admit;
//   - the same request (same key) is admitted once the revoke is undone (a
//     test-only row edit; the product has no un-revoke), so revocation is the
//     only cause of the refusal;
//   - and that admitted request still replays after a second revoke.
//
// The node is left as it was found (not revoked), so a caller can continue the
// operation's own lifecycle afterwards.
func assertRevokedAdmission(t *testing.T, ctx context.Context, db *sql.DB, node string, admit func() error) {
	t.Helper()
	assertRevokedAdmissionReplay(t, ctx, db, node, true, admit)
}

// assertRevokedAdmissionReplay is assertRevokedAdmission. With replay false it
// skips the replay step, for an admission that has no idempotency key (each
// call issues a new challenge, so there is nothing to replay).
func assertRevokedAdmissionReplay(t *testing.T, ctx context.Context, db *sql.DB, node string, replay bool, admit func() error) {
	t.Helper()
	var state string
	if e := db.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id=$1 AND revoked_at IS NULL`, node).Scan(&state); e != nil {
		t.Fatal(e)
	}
	undo := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET state=$2,revoked_at=NULL WHERE id=$1`, node, state); e != nil {
			t.Fatal(e)
		}
	}
	before := revokedAdmissionState(t, ctx, db)

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=$1`, node); e != nil {
		t.Fatal(e)
	}
	if e := admit(); !errors.Is(e, ErrConflict) {
		t.Fatal("admitted on a revoked node, or refused for another reason", e)
	}
	if revokedAdmissionState(t, ctx, db) != before {
		t.Fatal("refused admission wrote rows")
	}
	undo()

	// The revoke statements of RevokeWithReason, held open until the
	// admission waits behind them.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var blocker int
	if e = tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `SELECT state,revoked_at IS NOT NULL FROM nodes WHERE id=$1 FOR UPDATE`, node); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1`, node); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- admit() }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting bool
		if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		select {
		case got := <-done:
			t.Fatal("admission did not wait for the revoking transaction", got)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("admission never waited for the revoking transaction")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if got := <-done; !errors.Is(got, ErrConflict) {
		t.Fatal("admission slipped past a concurrent revoke", got)
	}
	if revokedAdmissionState(t, ctx, db) != before {
		t.Fatal("admission raced with a revoke wrote rows")
	}
	undo()

	if e := admit(); e != nil {
		t.Fatal("the same request refused on a node that is not revoked", e)
	}
	if revokedAdmissionState(t, ctx, db) == before {
		t.Fatal("admission wrote nothing")
	}

	if !replay {
		return
	}

	// The request admitted before a revoke still replays after it, because
	// the replay path runs before the node row lock. A fresh admission is
	// refused on a revoked node (above), so success here is the replay.
	admitted := revokedAdmissionState(t, ctx, db)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=$1`, node); e != nil {
		t.Fatal(e)
	}
	if e := admit(); e != nil {
		t.Fatal("an admission accepted before the revoke did not replay after it", e)
	}
	if revokedAdmissionState(t, ctx, db) != admitted {
		t.Fatal("replay after the revoke wrote rows")
	}
	undo()
}

// refusedResumeAttempt returns a claimed, never-launched resume whose refusal
// the node has observed: the state AbortCheckpointResume admits from.
func refusedResumeAttempt(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, start Command) (Command, hostruntime.CheckpointResumeRefusalResult) {
	t.Helper()
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
		t.Fatal(e)
	}
	return current, refused
}

// abortedResumeAttempt continues refusedResumeAttempt through a completed
// abort: the state ColdRecoverCheckpoint admits from.
func abortedResumeAttempt(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, start Command) Command {
	t.Helper()
	current, refused := refusedResumeAttempt(t, s, db, ctx, cert, start)
	r, _, e := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "abort")
	if e != nil {
		t.Fatal(e)
	}
	fence := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
	if _, _, e = s.CompleteCheckpointAbort(ctx, cert, fence); e != nil {
		t.Fatal(e)
	}
	onCheckpointBoot(t, ctx, db, current.NodeID, fence.Command.Resume.Manifest.Compatibility)
	return current
}

// CKP-104: every checkpoint admission whose operation only a node receipt can
// complete is refused for a machine on a revoked node, under the node row lock
// that Revoke takes. Machine deletion (Delete, DeleteCheckpointMachine) is not
// covered here: it waits on the owner's answer to the design's §5 Q4.
func TestCheckpointAdmissionsRefusedOnRevokedNode(t *testing.T) {
	t.Run("suspend", func(t *testing.T) {
		s, db, ctx, _, c, _ := execStoreFixture(t)
		assertRevokedAdmission(t, ctx, db, c.NodeID, func() error {
			_, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend")
			return e
		})
	})
	t.Run("collect", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		first, firstReceipt := collectionResumeAttempt(t, s, ctx, cert, start, "first", nil)
		if _, _, e := s.CompleteResume(ctx, cert, firstReceipt); e != nil {
			t.Fatal(e)
		}
		_, currentReceipt := collectionResumeAttempt(t, s, ctx, cert, first, "second", &firstReceipt)
		if _, _, e := s.CompleteResume(ctx, cert, currentReceipt); e != nil {
			t.Fatal(e)
		}
		assertRevokedAdmission(t, ctx, db, start.NodeID, func() error {
			_, _, e := s.CollectCheckpoint(ctx, "operator", execProject, firstReceipt.Command.Manifest.CheckpointID, "collect")
			return e
		})
	})
	t.Run("abort", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		current, _ := refusedResumeAttempt(t, s, db, ctx, cert, start)
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "abort")
			return e
		})
	})
	t.Run("cold_recover", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		current := abortedResumeAttempt(t, s, db, ctx, cert, start)
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true)
			return e
		})
	})
	t.Run("cold_dispose", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		current := abortedResumeAttempt(t, s, db, ctx, cert, start)
		if _, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true); e != nil {
			t.Fatal(e)
		}
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.DisposeCheckpointCold(ctx, "operator", execProject, current.MachineID, "dispose")
			return e
		})
	})
	t.Run("resume_retire", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
			t.Fatal(e)
		}
		current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
		cp, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
		if e != nil {
			t.Fatal(e)
		}
		identity := current.CheckpointResume.ResumeIdentity()
		expected := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
		pin := strings.Repeat("e", 64)
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin)
			return e
		})
	})
	t.Run("resume_dispose", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
			t.Fatal(e)
		}
		current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
		cp := disposalRetireAttempt(t, s, db, ctx, cert, current, "retire")
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "dispose", cp.ResumeRetirementCommand.OperationID)
			return e
		})
	})
	t.Run("ordinary_resume_dispose", func(t *testing.T) {
		s, db, ctx, cert, current, _, in := ordinaryRecoveryFixture(t)
		if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
			t.Fatal(err)
		}
		o, _, err := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
		q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
		if _, err = s.AuthorizeOrdinaryResumeRecovery(ctx, cert, x); err != nil {
			t.Fatal(err)
		}
		result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: x.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: time.Now().UTC()}
		if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil {
			t.Fatal(err)
		}
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
			return e
		})
	})
}

// ordinaryChain is the ordinary resume recovery chain of
// testOrdinarySourceCleanup (failed resume, recovery, disposal, cleanup), driven
// on a live node up to one stage.
type ordinaryChain struct {
	s                 *Store
	db                *sql.DB
	ctx               context.Context
	cert              *x509.Certificate
	current           Command
	in                OrdinaryResumeRecoveryAdmission
	recovery          OrdinaryResumeRecoveryOperation
	recoveryExecution hostruntime.OrdinaryResumeRecoveryExecution
	disposal          OrdinaryResumeDisposalOperation
	disposalExecution hostruntime.OrdinaryResumeDisposalExecution
	cleanup           OrdinaryResumeCleanupOperation
	cleanupExecution  hostruntime.OrdinaryResumeCleanupExecution
}

const (
	chainRecoverable = iota
	chainRecoveryAuthorized
	chainDisposalAuthorized
	chainDisposed
	chainCleanupAuthorized
)

func newOrdinaryChain(t *testing.T, stage int) ordinaryChain {
	t.Helper()
	s, db, _, cert, start, _ := execStoreFixture(t)
	ctx := ordinaryDrainContext(t)
	prior := warmCleanupCycle(t, s, ctx, cert, start, "predecessor")
	var priorRaw []byte
	if err := db.QueryRowContext(ctx, `SELECT resume_receipt FROM machine_checkpoints WHERE resume_operation_id=$1`, prior.OperationID).Scan(&priorRaw); err != nil {
		t.Fatal(err)
	}
	var priorResult hostruntime.ResumeResult
	if err := json.Unmarshal(priorRaw, &priorResult); err != nil {
		t.Fatal(err)
	}
	current, _ := collectionResumeAttempt(t, s, ctx, cert, prior, "failed-current", &priorResult)
	in := ordinaryRecoveryAdmissionFor(t, db, ctx, current)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	x := ordinaryChain{s: s, db: db, ctx: ctx, cert: cert, current: current, in: in}
	if stage == chainRecoverable {
		return x
	}
	o, _, err := s.RequestOrdinaryResumeRecovery(ctx, "admin", execProject, current.MachineID, "recover", in)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(o.Command.NotBefore) + 10*time.Millisecond)
	q, _, err := s.PrepareOrdinaryResumeRecovery(ctx, cert, o.Command.OperationID, o.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	now := q.IssuedAt
	p := hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: o.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), SourceEvidenceSHA256: strings.Repeat("c", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: o.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 300, StartTicks: 3000}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, HelperSHA256: o.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: o.Command, Preparation: p}
	recoveryGrant, err := s.AuthorizeOrdinaryResumeRecovery(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	x.recovery, x.recoveryExecution = o, e
	if stage == chainRecoveryAuthorized {
		return x
	}
	result := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: o.Command, Preparation: p, ExecutionSHA256: e.SHA256(), FenceSHA256: o.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("d", 64), ResourceInventorySHA256: strings.Repeat("e", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: recoveryGrant.Payload.IssuedAt}
	if _, _, err = s.CompleteOrdinaryResumeRecovery(ctx, cert, result); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.DisposeOrdinaryResume(ctx, "admin", execProject, current.MachineID, "dispose", o.Command.OperationID, in.RecoveryHelperSHA256)
	if err != nil {
		t.Fatal(err)
	}
	dq, _, err := s.PrepareOrdinaryResumeDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	at := dq.IssuedAt
	executor := p.Executor
	executor.ObservedAt = at
	dp := hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: d.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("b", 64), QuarantineSHA256: strings.Repeat("c", 64), Executor: executor, RootBytes: o.Command.Prepared.RootSize, DataBytes: o.Command.Prepared.DataSize, PreparedAt: at, ExpiresAt: dq.ExpiresAt}
	de := hostruntime.OrdinaryResumeDisposalExecution{Command: d.Command, Preparation: dp}
	grant, err := s.AuthorizeOrdinaryResumeDisposal(ctx, cert, de)
	if err != nil {
		t.Fatal(err)
	}
	x.disposal, x.disposalExecution = d, de
	if stage == chainDisposalAuthorized {
		return x
	}
	dr := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: d.Command, Preparation: dp, ExecutionSHA256: de.SHA256(), TerminalFenceSHA256: o.Command.FenceSHA256(), QuarantineSHA256: dp.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: dp.RootBytes, RemovedDataBytes: dp.DataBytes, ReleasedCopyDiskMiB: d.CopyDiskMiB, CompletedAt: grant.Payload.IssuedAt}
	if _, _, err = s.CompleteOrdinaryResumeDisposal(ctx, cert, dr); err != nil {
		t.Fatal(err)
	}
	if stage == chainDisposed {
		return x
	}
	cleanup, _, err := s.CleanupOrdinaryResume(ctx, "admin", execProject, current.MachineID, "cleanup", d.Command.OperationID, in.RecoveryHelperSHA256)
	if err != nil {
		t.Fatal(err)
	}
	cq, _, err := s.PrepareOrdinaryResumeCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	cx := executor
	cx.HelperSHA256 = cleanup.Command.HelperSHA256
	cx.ObservedAt = cq.IssuedAt
	cp := hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: cleanup.Command.SHA256(), RequestSHA256: cq.SHA256(), SessionID: strings.Repeat("bc", 16), PlanSHA256: strings.Repeat("d", 64), RemainingInventorySHA256: strings.Repeat("e", 64), Executor: cx, Amounts: cleanup.Amounts, PreparedAt: cq.IssuedAt, ExpiresAt: cq.ExpiresAt}
	ce := hostruntime.OrdinaryResumeCleanupExecution{Command: cleanup.Command, Preparation: cp}
	if _, err = s.AuthorizeOrdinaryResumeCleanup(ctx, cert, ce); err != nil {
		t.Fatal(err)
	}
	x.cleanup, x.cleanupExecution = cleanup, ce
	return x
}

// launchedTransition is terminalTransitionFixture with the launch completed:
// the state a transition ownership observation is requested from.
func launchedTransition(t *testing.T) (*Store, *sql.DB, context.Context, TransitionOperation) {
	t.Helper()
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	c := r.Command
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	ev := c.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
	g, err := s.authorizeTransitionResume(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	status := runtimeReport(c, "running", true).Status
	status.StartedAt = g.Payload.IssuedAt
	status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
	shape := c.Template.EffectiveRuntimeProfile()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	launched := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionResume(ctx, cert, launched); err != nil {
		t.Fatal(err)
	}
	return s, db, ctx, r
}

// CKP-104, second slice: the recovery, repair, cleanup and transition
// admissions that #898 listed as not reviewed. Each creates an operation that
// only a node receipt completes, so each is refused for a machine on a revoked
// node, under the node row lock Revoke takes. Five transition admissions
// (ambiguous, ambiguous disposal, disposal, predecessor disposal, observation)
// were already refused this way by transitionRecoveryCurrent, which reads
// revoked_at after their node row lock; these subtests pin that.
func TestCheckpointRecoveryAdmissionsRefusedOnRevokedNode(t *testing.T) {
	t.Run("cold_launch_recover", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		current := abortedResumeAttempt(t, s, db, ctx, cert, start)
		if _, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true); e != nil {
			t.Fatal(e)
		}
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.RecoverCheckpointColdLaunch(ctx, "operator", execProject, current.MachineID, "recover", true)
			return e
		})
	})
	t.Run("cold_contained_recover", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		current := abortedResumeAttempt(t, s, db, ctx, cert, start)
		if _, _, e := s.ColdRecoverCheckpoint(ctx, "operator", execProject, current.MachineID, "cold", true); e != nil {
			t.Fatal(e)
		}
		assertRevokedAdmission(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.RecoverCheckpointColdContained(ctx, "operator", execProject, current.MachineID, "recover", true, true)
			return e
		})
	})
	t.Run("ordinary_recover", func(t *testing.T) {
		x := newOrdinaryChain(t, chainRecoverable)
		assertRevokedAdmission(t, x.ctx, x.db, x.current.NodeID, func() error {
			_, _, e := x.s.RequestOrdinaryResumeRecovery(x.ctx, "admin", execProject, x.current.MachineID, "recover", x.in)
			return e
		})
	})
	t.Run("ordinary_recovery_repair", func(t *testing.T) {
		x := newOrdinaryChain(t, chainRecoveryAuthorized)
		in := OrdinaryResumeRecoveryRepairAdmission{RecoveryOperationID: x.recovery.Command.OperationID, RecoveryCommandSHA256: x.recovery.Command.SHA256(), PriorExecutionSHA256: x.recoveryExecution.SHA256()}
		assertRevokedAdmission(t, x.ctx, x.db, x.current.NodeID, func() error {
			_, _, e := x.s.RequestOrdinaryResumeRecoveryRepair(x.ctx, "admin", execProject, x.current.MachineID, "repair", in)
			return e
		})
	})
	t.Run("ordinary_disposal_repair", func(t *testing.T) {
		x := newOrdinaryChain(t, chainDisposalAuthorized)
		in := OrdinaryDisposalRepairAdmission{DisposalOperationID: x.disposal.Command.OperationID, PriorExecutionSHA256: x.disposalExecution.SHA256()}
		assertRevokedAdmission(t, x.ctx, x.db, x.current.NodeID, func() error {
			_, _, e := x.s.RepairOrdinaryResumeDisposal(x.ctx, "admin", execProject, x.current.MachineID, "repair", in)
			return e
		})
	})
	t.Run("ordinary_cleanup", func(t *testing.T) {
		x := newOrdinaryChain(t, chainDisposed)
		assertRevokedAdmission(t, x.ctx, x.db, x.current.NodeID, func() error {
			_, _, e := x.s.CleanupOrdinaryResume(x.ctx, "admin", execProject, x.current.MachineID, "cleanup", x.disposal.Command.OperationID, x.in.RecoveryHelperSHA256)
			return e
		})
	})
	t.Run("ordinary_cleanup_repair", func(t *testing.T) {
		x := newOrdinaryChain(t, chainCleanupAuthorized)
		in := OrdinaryCleanupRepairAdmission{CleanupOperationID: x.cleanup.Command.OperationID, PriorExecutionSHA256: x.cleanupExecution.SHA256()}
		assertRevokedAdmission(t, x.ctx, x.db, x.current.NodeID, func() error {
			_, _, e := x.s.RepairOrdinaryResumeCleanup(x.ctx, "admin", execProject, x.current.MachineID, "repair", in)
			return e
		})
	})
	t.Run("transition_admit", func(t *testing.T) {
		s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
		if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
			t.Fatal(e)
		}
		prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
			t.Fatal(e)
		}
		if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
			t.Fatal(e)
		}
		assertRevokedAdmission(t, ctx, db, old.NodeID, func() error {
			_, _, e := s.AdmitCheckpointTransition(ctx, "operator", execProject, old.MachineID, "admit", prep.ID)
			return e
		})
	})
	t.Run("transition_disposal", func(t *testing.T) {
		s, db, ctx, cert, admitted := terminalTransitionFixture(t)
		terminal, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, admitted.Command.MachineID, "terminal", "never_launched", transitionExpectedOwner(admitted))
		if err != nil {
			t.Fatal(err)
		}
		tq, _, err := s.prepareTransitionTerminal(ctx, cert, terminal.Command.OperationID, terminal.Command.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		tp := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: terminal.Command.SHA256(), RequestSHA256: tq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: tq.IssuedAt, ExpiresAt: tq.ExpiresAt}
		if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: terminal.Command, Preparation: tp}); err != nil {
			t.Fatal(err)
		}
		tr := hostruntime.TransitionTerminalResult{Version: 1, Command: terminal.Command, Preparation: tp, QuarantineSHA256: strings.Repeat("9", 64), CompletedAt: time.Now().UTC()}
		if _, _, err = s.completeTransitionTerminal(ctx, cert, tr); err != nil {
			t.Fatal(err)
		}
		assertRevokedAdmission(t, ctx, db, admitted.Command.NodeID, func() error {
			_, _, e := s.RequestCheckpointTransitionDisposal(ctx, "admin", execProject, admitted.Command.MachineID, "dispose", terminal.Command.OperationID)
			return e
		})
	})
	t.Run("transition_predecessor_disposal", func(t *testing.T) {
		s, db, ctx, _, admitted := terminalTransitionFixture(t)
		var retirement string
		if err := db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, admitted.CheckpointID).Scan(&retirement); err != nil {
			t.Fatal(err)
		}
		assertRevokedAdmission(t, ctx, db, admitted.Command.NodeID, func() error {
			_, _, e := s.RequestCheckpointTransitionPredecessorDisposal(ctx, "admin", execProject, admitted.Command.MachineID, "predecessor", retirement)
			return e
		})
	})
	t.Run("transition_observation", func(t *testing.T) {
		s, db, ctx, r := launchedTransition(t)
		// Each request issues a new challenge; there is no key to replay.
		assertRevokedAdmissionReplay(t, ctx, db, r.Command.NodeID, false, func() error {
			_, _, e := s.RequestCheckpointTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
			return e
		})
	})
	t.Run("transition_ambiguous_and_disposal", func(t *testing.T) {
		withShortLaunch(t, nil, "", func(x shortLaunch) {
			s, db, ctx, cert, c := x.s, x.db, x.ctx, x.cert, x.r.Command
			prepared := ambiguousPrepared(x)
			time.Sleep(time.Until(x.grant.Payload.ExpiresAt) + time.Millisecond)
			var op TransitionAmbiguousOperation
			assertRevokedAdmission(t, ctx, db, c.NodeID, func() error {
				var e error
				op, _, e = s.RequestCheckpointTransitionAmbiguous(ctx, "admin", execProject, c.MachineID, "ambiguous", transitionExpectedOwner(x.r), x.authority, prepared)
				return e
			})
			aq, _, err := s.prepareTransitionAmbiguous(ctx, cert, op.Command.OperationID, op.Command.SHA256())
			if err != nil {
				t.Fatal(err)
			}
			ap := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: aq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: aq.IssuedAt, ExpiresAt: aq.ExpiresAt}
			if _, err = s.authorizeTransitionAmbiguous(ctx, cert, hostruntime.TransitionAmbiguousExecution{Command: op.Command, Preparation: ap}); err != nil {
				t.Fatal(err)
			}
			pin, _ := prepared.SHA256()
			at := time.Now().UTC()
			result := hostruntime.TransitionAmbiguousResult{Version: 1, Command: op.Command, Preparation: ap, Absence: hostruntime.TransitionAmbiguousAbsence{Version: 1, CommandSHA256: op.Command.SHA256(), PreparedSHA256: pin, Cgroup: prepared.Cgroup, Helper: prepared.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("4", 64), ResourceInventorySHA256: strings.Repeat("5", 64), ObservedAt: at}, QuarantineSHA256: strings.Repeat("9", 64), CompletedAt: at}
			if _, _, err = s.completeTransitionAmbiguous(ctx, cert, result); err != nil {
				t.Fatal(err)
			}
			assertRevokedAdmission(t, ctx, db, c.NodeID, func() error {
				_, _, e := s.RequestCheckpointTransitionAmbiguousDisposal(ctx, "admin", execProject, c.MachineID, "dispose", op.Command.OperationID)
				return e
			})
		})
	})
}

// assertAllowedOnRevokedNode checks that a release the control plane completes
// alone is not refused on a revoked node: the release runs while a revoke holds
// the node row, waits for it, and still succeeds once the revoke commits.
func assertAllowedOnRevokedNode(t *testing.T, ctx context.Context, db *sql.DB, node string, release func() error) {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var blocker int
	if e = tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `SELECT state FROM nodes WHERE id=$1 FOR UPDATE`, node); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1`, node); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- release() }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting bool
		if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		select {
		case got := <-done:
			t.Fatal("release did not wait for the revoking transaction", got)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("release never waited for the revoking transaction")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if got := <-done; got != nil {
		t.Fatal("control-plane release refused on a revoked node", got)
	}
}

// The two releases the control plane completes from its own rows stay
// available on a revoked node: they are how holds there are given back.
func TestCheckpointControlPlaneReleasesAllowedOnRevokedNode(t *testing.T) {
	t.Run("discovery_cancel", func(t *testing.T) {
		s, db, ctx, _, current, _ := execStoreFixture(t)
		r, _, e := s.Suspend(ctx, "operator", execProject, current.MachineID, "suspend")
		if e != nil {
			t.Fatal(e)
		}
		assertAllowedOnRevokedNode(t, ctx, db, current.NodeID, func() error {
			_, _, e := s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel")
			return e
		})
		var released bool
		if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, r.ID).Scan(&released); e != nil || !released {
			t.Fatal("discovery hold not released", e)
		}
	})
	t.Run("transition_cancel", func(t *testing.T) {
		f := newCancelFixture(t)
		var out TransitionCancelOperation
		assertAllowedOnRevokedNode(t, f.ctx, f.db, f.r.Command.NodeID, func() error {
			var e error
			out, _, e = f.cancel("cancel", f.request())
			return e
		})
		if out.Outcome != TransitionCancelOutcome || out.ReleasedCopyDiskMiB == 0 {
			t.Fatalf("cancel record %+v", out)
		}
	})
}

// The #898 review found that no test pins Suspend's lock order. Suspend takes
// the project quota row before the node row, like Start (restart.go). One that
// took the node row first would deadlock with a cold start of another machine
// of the project on the same node: the start holds the quota row and waits for
// the node row while the suspend holds the node row and waits for the quota row.
func TestCheckpointSuspendLocksQuotaBeforeNode(t *testing.T) {
	s, db, ctx, cert, c, template := execStoreFixture(t)
	peer := execStoreMachine(t, s, ctx, cert, template, "peer")
	stop, _, e := s.Stop(ctx, "operator", execProject, peer.MachineID, "stop")
	if e != nil {
		t.Fatal(e)
	}
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY received_at DESC LIMIT 1`, peer.OperationID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var stopped RuntimeObservation
	if e = json.Unmarshal(raw, &stopped); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &now
	stopped.Status.Evidence.CleanupVerified = true
	stopped.ReportKey = strings.Repeat("6", 32)
	stopped.ObservedAt = now
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: peer.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}

	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, execProject); e != nil {
		t.Fatal(e)
	}
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			var waiting int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND wait_event_type='Lock' AND pid<>pg_backend_pid()`).Scan(&waiting); e != nil {
				t.Fatal(e)
			}
			if waiting >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("waiters", waiting, "want", n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	race, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	started, suspended := make(chan error, 1), make(chan error, 1)
	// The start queues first on the quota row, so it is granted it first.
	go func() { _, _, e := s.Start(race, "operator", execProject, peer.MachineID, "start"); started <- e }()
	waitFor(1)
	go func() { _, _, e := s.Suspend(race, "operator", execProject, c.MachineID, "suspend"); suspended <- e }()
	waitFor(2)
	if e = hold.Rollback(); e != nil {
		t.Fatal(e)
	}
	if e = <-started; e != nil {
		t.Fatal("cold start beside a suspend", e)
	}
	if e = <-suspended; e != nil {
		t.Fatal("suspend beside a cold start", e)
	}
}
