//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// revokedAdmissionState is every row a checkpoint admission writes. A refused
// admission must leave all of it unchanged.
func revokedAdmissionState(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()
	var raw string
	if e := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT count(*) FROM operations),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM machines t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.machine_id) FROM machine_reservations t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.machine_id) FROM machine_idle_policies t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM machine_checkpoints t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.checkpoint_id) FROM machine_checkpoint_reservations t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.operation_id) FROM machine_checkpoint_cold_recoveries t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.operation_id) FROM checkpoint_resume_retirements t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.operation_id) FROM checkpoint_resume_disposals t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.operation_id) FROM checkpoint_ordinary_resume_disposals t))::text`).Scan(&raw); e != nil {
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
func assertRevokedAdmission(t *testing.T, ctx context.Context, db *sql.DB, node string, admit func() error) {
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
