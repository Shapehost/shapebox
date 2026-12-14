//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestClaimedResumeRetirementRetryAccounting(t *testing.T) {
	testClaimedResumeRetirementRetryAccounting(t, false)
}

func TestClaimedResumeRetirementRetryAccountingCommitFailure(t *testing.T) {
	testClaimedResumeRetirementRetryAccounting(t, true)
}

func testClaimedResumeRetirementRetryAccounting(t *testing.T, injectCommitFailure bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "claimed-attempt")
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	pin := strings.Repeat("e", 64)
	if _, _, e = s.RetireCheckpointResume(ctx, "operator", execProject, current.MachineID, "retire", expected, pin, pin); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("ordinary operator attested historical executable", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	r, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin)
	if e != nil {
		t.Fatal(e)
	}
	same, replayed, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin)
	if e != nil || !replayed || same.ResumeRetirementCommand.SHA256() != r.ResumeRetirementCommand.SHA256() {
		t.Fatal("admission replay", e)
	}
	wantOperatorAdmissions(t, ctx, db, "machine.checkpoint.resume-retire", "admin", true)
	if _, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, strings.Repeat("f", 64), pin); !errors.Is(e, ErrConflict) {
		t.Fatal("changed provenance replay", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("retired signer remains open", e)
	}
	if _, _, e = s.CompleteResume(ctx, cert, launched); !errors.Is(e, ErrConflict) {
		t.Fatal("late launch after fence", e)
	}
	var computeHeld bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&computeHeld); e != nil || !computeHeld {
		t.Fatal("intent released compute", e)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, r.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.CheckpointResumeRetirementExecution{Command: q.Command, Preparation: p}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, execution); e != nil {
		t.Fatal(e)
	}
	// A replacement live session may repair the same durable command, while
	// the original authorization remains available for an already-published result.
	repaired := execution
	repaired.Preparation.SessionID = strings.Repeat("f", 32)
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, repaired); e != nil {
		t.Fatal("same-command repair session", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, repaired); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked authority replay", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: p, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: p.PreparedAt.Add(time.Microsecond)}
	bad := result
	bad.Preparation.InventorySHA256 = strings.Repeat("f", 64)
	bad.QuarantineSHA256 = bad.Preparation.InventorySHA256
	if _, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("unauthorized inventory", e)
	}
	confirmed := checkpointReleaseCommit(t, ctx, s, injectCommitFailure, result.Command.OperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteCheckpointResumeRetirement(ctx, cert, result)
	})
	if !sameCheckpointJSON(confirmed.ResumeRetirementReceipt, result) {
		t.Fatal("confirmed retry changed the receipt")
	}
	r = confirmed
	if _, replayed, e = s.CompleteCheckpointResumeRetirement(ctx, cert, result); e != nil || !replayed {
		t.Fatal("completion replay", e)
	}
	inventory, e := s.List(ctx, "operator", execProject)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, machine := range inventory {
		if machine.ID == current.MachineID {
			found = true
			if machine.LifecycleOperationID != result.Command.OperationID {
				t.Fatal("retirement lifecycle pointer lost")
			}
		}
	}
	if !found {
		t.Fatal("retired machine missing")
	}
	var generation int64
	var operation, desired string
	if e = db.QueryRowContext(ctx, `SELECT generation,current_operation_id,desired_state FROM machines WHERE id=$1`, current.MachineID).Scan(&generation, &operation, &desired); e != nil || generation != current.Generation || operation != current.OperationID || desired != "suspended" {
		t.Fatal("generation rollback", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL AND released_at IS NULL AND disk_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&computeHeld); e != nil || !computeHeld {
		t.Fatal("storage released or compute retained", e)
	}

	if _, _, e = s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "unsafe-delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("legacy cleanup accepted quarantine", e)
	}
	// A fresh copy must be charged before assigning another incarnation.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	u, e := usage(ctx, tx, "project_id", execProject)
	if e != nil {
		tx.Rollback()
		t.Fatal(e)
	}
	tx.Rollback()
	var quotaDisk int64
	if e = db.QueryRowContext(ctx, `SELECT disk_mib FROM project_quotas WHERE project_id=$1`, execProject).Scan(&quotaDisk); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_quotas SET disk_mib=$2 WHERE project_id=$1`, execProject, u.DiskMiB); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, "quota-denied"); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("retry omitted retained-copy quota", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE project_quotas SET disk_mib=$2 WHERE project_id=$1`, execProject, quotaDisk); e != nil {
		t.Fatal(e)
	}
	next, _, e := s.Resume(ctx, "operator", execProject, current.MachineID, "fresh-retry")
	if e != nil {
		t.Fatal(e)
	}
	if next.ResumeCommand.Generation != current.Generation+1 || next.ResumeCommand.OperationID == current.OperationID || !next.ResumeCommand.Valid() || next.ResumeCommand.CheckpointResume.Version != 2 {
		t.Fatal("invalid fresh successor")
	}
	var held int64
	if e = db.QueryRowContext(ctx, `SELECT sum(additional_disk_mib) FROM checkpoint_resume_attempts WHERE checkpoint_id=$1`, r.ID).Scan(&held); e != nil || held != current.Template.MemoryMiB+current.Template.DiskMiB+64 {
		t.Fatal("retry copy not charged", held, e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, next.ResumeCommand.SHA256()); e != nil {
		t.Fatal("fresh retry denied", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("old attempt signed", e)
	}
	historical, replayed, e := s.CompleteCheckpointResumeRetirement(ctx, cert, result)
	if e != nil || !replayed || historical.ResumeCommand.OperationID != current.OperationID {
		t.Fatal("history overwritten", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_resume_attempts SET additional_disk_mib=0 WHERE operation_id=$1`, next.ResumeCommand.OperationID); e == nil {
		t.Fatal("immutable storage charge rewritten")
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire", expected, pin, pin); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("demoted admin replay", e)
	}
}
