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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// retirementHolds is every hold a refusal must leave exactly as it was: the
// machine row, its reservation, the checkpoint reservation, the attempt's
// copy charge and the absence of any copy release or disposal.
func retirementHolds(ctx context.Context, t *testing.T, db *sql.DB, machine, cp string) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT concat_ws('|',
 (SELECT to_jsonb(m)-'updated_at' FROM machines m WHERE id=$1),
 (SELECT to_jsonb(r) FROM machine_reservations r WHERE machine_id=$1),
 (SELECT to_jsonb(k) FROM machine_checkpoint_reservations k WHERE checkpoint_id=$2),
 (SELECT jsonb_agg(jsonb_build_array(a.operation_id,a.additional_disk_mib,a.resume_receipt IS NOT NULL) ORDER BY a.operation_id) FROM checkpoint_resume_attempts a WHERE a.checkpoint_id=$2),
 (SELECT count(*) FROM checkpoint_resume_copy_releases WHERE checkpoint_id=$2),
 (SELECT count(*) FROM checkpoint_resume_disposals WHERE checkpoint_id=$2))`, machine, cp).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

// CKP-103: a retirement the helper refused before any execution authority
// settles back to resuming, releasing nothing; a corrected retirement of the
// same attempt is then admitted and completes on the existing path, and only
// that completion releases compute.
func TestRefusedResumeRetirementSettlesBackToResuming(t *testing.T) {
	checkRefusedRetirementCorrection(t, hostruntime.ResumeRetirementRefusedPolicy)
}

func TestRefusedResumeRetirementCorrectsHistoricalProvenance(t *testing.T) {
	checkRefusedRetirementCorrection(t, hostruntime.ResumeRetirementRefusedProvenance)
}

func checkRefusedRetirementCorrection(t *testing.T, reason string) {
	t.Helper()
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "refused-attempt")
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	pin, mistyped := strings.Repeat("e", 64), strings.Repeat("d", 64)
	before := retirementHolds(ctx, t, db, current.MachineID, r.ID)

	// A wrong helper pin and a wrong historical capture pin use the same
	// settlement path. The correction must change exactly the mistaken pin.
	helper, provenance := mistyped, pin
	if reason == hostruntime.ResumeRetirementRefusedProvenance {
		helper, provenance = pin, mistyped
	}
	first, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire-mistyped", expected, helper, provenance)
	if e != nil {
		t.Fatal(e)
	}
	command := *first.ResumeRetirementCommand
	refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: command, RequestSHA256: strings.Repeat("a", 64), Reason: reason, RefusedAt: command.IssuedAt}
	// No preparation was ever issued: nothing binds the refusal.
	if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, refusal); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal without a preparation request", e)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	refusal.RequestSHA256 = q.SHA256()
	refusal.RefusedAt = q.IssuedAt.Add(time.Millisecond)
	for name, mutate := range map[string]func(*hostruntime.CheckpointResumeRetirementRefusal){
		"before request": func(v *hostruntime.CheckpointResumeRetirementRefusal) { v.RefusedAt = q.IssuedAt.Add(-time.Nanosecond) },
		"after request":  func(v *hostruntime.CheckpointResumeRetirementRefusal) { v.RefusedAt = q.ExpiresAt },
		"later request":  func(v *hostruntime.CheckpointResumeRetirementRefusal) { v.RequestSHA256 = strings.Repeat("b", 64) },
		"unknown retirement": func(v *hostruntime.CheckpointResumeRetirementRefusal) {
			v.Command.OperationID = strings.Repeat("9", 32)
		},
		"future": func(v *hostruntime.CheckpointResumeRetirementRefusal) {
			v.RequestSHA256 = strings.Repeat("b", 64)
			v.RefusedAt = time.Now().Add(time.Hour)
		},
	} {
		v := refusal
		mutate(&v)
		if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, v); !errors.Is(e, ErrConflict) && !errors.Is(e, ErrInvalid) {
			t.Fatal("accepted", name, e)
		}
	}
	untyped := refusal
	untyped.Reason = "timeout"
	if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, untyped); !errors.Is(e, ErrInvalid) {
		t.Fatal("untyped refusal", e)
	}
	settled, replayed, e := s.RefuseCheckpointResumeRetirement(ctx, cert, refusal)
	if e != nil || replayed || settled.State != "resuming" || settled.ResumeRetirementRefusal == nil || settled.ResumeRetirementRefusal.SHA256() != refusal.SHA256() || settled.ResumeRetirementReceipt != nil || settled.NodeID != r.NodeID {
		t.Fatal("refusal settlement", e)
	}
	if again, replayed, e := s.RefuseCheckpointResumeRetirement(ctx, cert, refusal); e != nil || !replayed || again.ResumeRetirementRefusal.SHA256() != refusal.SHA256() {
		t.Fatal("refusal replay", e)
	}
	other := refusal
	other.Reason = hostruntime.ResumeRetirementRefusedSession
	if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, other); !errors.Is(e, ErrConflict) {
		t.Fatal("a different refusal replaced the settled one", e)
	}

	// The current view is the pre-admission one; nothing was released.
	view, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, r.ID))
	if e != nil || view.State != "resuming" || view.ResumeRetirementCommand != nil || view.ResumeRetirementReceipt != nil || view.ResumeCommand == nil || view.ResumeCommand.OperationID != current.OperationID {
		t.Fatal("current view after refusal", e)
	}
	if after := retirementHolds(ctx, t, db, current.MachineID, r.ID); after != before {
		t.Fatalf("refusal changed holds:\n%s\n%s", before, after)
	}
	var status string
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, command.OperationID).Scan(&status); e != nil || status != "failed" {
		t.Fatal("refused operation status", status, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, current.OperationID).Scan(&status); e != nil || status == "canceled" {
		t.Fatal("refusal canceled the claimed resume", status, e)
	}
	// The refused command has no further authority.
	if _, _, e = s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, command.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("refused command prepared again", e)
	}
	p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: q.Command, Preparation: p}); !errors.Is(e, ErrConflict) {
		t.Fatal("refused command authorized", e)
	}
	stale := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: p, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: p.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, stale); !errors.Is(e, ErrConflict) {
		t.Fatal("refused command completed", e)
	}
	// The operator's admission replay shows the settled history.
	history, replayed, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire-mistyped", expected, helper, provenance)
	if e != nil || !replayed || history.State != "resuming" || history.ResumeRetirementRefusal == nil || history.ResumeRetirementRefusal.SHA256() != refusal.SHA256() {
		t.Fatal("admission replay after refusal", e)
	}

	// The previous operation cannot be reused for a different digest.
	if _, _, err := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire-mistyped", expected, pin, pin); !errors.Is(err, ErrConflict) {
		t.Fatal("corrected digest with old idempotency key", err)
	}

	// A corrected retirement of the same attempt is admitted and completes.
	corrected, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire-corrected", expected, pin, pin)
	if e != nil || corrected.State != "resume_retiring" || corrected.ResumeRetirementCommand.OperationID == command.OperationID {
		t.Fatal("corrected retirement", e)
	}
	if after := retirementHolds(ctx, t, db, current.MachineID, r.ID); after != before {
		t.Fatal("admission changed holds")
	}
	// The machine list resolves the current attempt's retirement while a
	// refused and an admitted retirement of that attempt coexist.
	listed, e := s.List(ctx, "operator", execProject)
	if e != nil {
		t.Fatal("machine list with refused history", e)
	}
	found := false
	for _, machine := range listed {
		if machine.ID == current.MachineID {
			found = true
			if machine.LifecycleOperationID != corrected.ResumeRetirementCommand.OperationID {
				t.Fatal("list names the refused retirement", machine.LifecycleOperationID)
			}
		}
	}
	if !found {
		t.Fatal("machine missing from list")
	}
	q2, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, corrected.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	p2 := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q2.Command.SHA256(), RequestSHA256: q2.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q2.IssuedAt, ExpiresAt: q2.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: q2.Command, Preparation: p2}); e != nil {
		t.Fatal(e)
	}
	// Execution authority closes the refusal path for this retirement.
	late := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: q2.Command, RequestSHA256: q2.SHA256(), Reason: hostruntime.ResumeRetirementRefusedOwnership, RefusedAt: q2.IssuedAt.Add(time.Millisecond)}
	if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, late); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal after an execution grant", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET refusal='{}',completed_at=clock_timestamp() WHERE operation_id=$1`, q2.Command.OperationID); e == nil {
		t.Fatal("schema accepted a refusal beside an execution")
	}
	if after := retirementHolds(ctx, t, db, current.MachineID, r.ID); after != before {
		t.Fatal("authorization changed holds")
	}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q2.Command, FenceSHA256: q2.Command.FenceSHA256(), Preparation: p2, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: p2.PreparedAt.Add(time.Microsecond)}
	done, _, e := s.CompleteCheckpointResumeRetirement(ctx, cert, result)
	if e != nil || done.State != "resume_retryable" {
		t.Fatal("corrected completion", e)
	}
	var computeReleased, storageHeld bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL, released_at IS NULL AND disk_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&computeReleased, &storageHeld); e != nil || !computeReleased || !storageHeld {
		t.Fatal("completion release", e)
	}
	// Typed disposal (#213/#215) of the completed retirement is unchanged: it
	// releases the attempt's copy exactly once, at its own receipt.
	retirementID := corrected.ResumeRetirementCommand.OperationID
	disposal, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "dispose-corrected", retirementID)
	if e != nil {
		t.Fatal("disposal admission", e)
	}
	dq, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, disposal.OperationID, disposal.Command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	dp := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: dq.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: dq.Command, Preparation: dp}); e != nil {
		t.Fatal(e)
	}
	var releases int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_copy_releases WHERE checkpoint_id=$1`, r.ID).Scan(&releases); e != nil || releases != 0 {
		t.Fatal("copy released before the disposal receipt", releases, e)
	}
	disposed := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: dq.Command, Preparation: dp, QuarantineSHA256: dq.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: disposal.CopyDiskMiB, CompletedAt: dp.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, disposed); e != nil {
		t.Fatal("disposal completion", e)
	}
	// The refused row stays settled history and no longer looks unfinished.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var unfinished int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_retirements WHERE checkpoint_id=$1 AND result IS NULL AND refusal IS NULL`, r.ID).Scan(&unfinished); e != nil || unfinished != 0 {
		t.Fatal("unfinished retirement after completion", unfinished, e)
	}
	cp, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, r.ID))
	if e != nil || cp.ResumeRetirementReceipt == nil || cp.ResumeRetirementReceipt.SHA256() != result.SHA256() {
		t.Fatal("current view does not name the completed retirement", e)
	}
	if refs, e := checkpointDisposalReferences(ctx, tx, cp); e != nil || len(refs) != 1 {
		t.Fatal("refused history breaks disposal references", len(refs), e)
	}
	if typed, e := rebootTypedResumeDisposals(ctx, tx, cp); e != nil || len(typed) != 1 {
		t.Fatal("refused history breaks reboot disposal binding", len(typed), e)
	}
	// With the checkpoint retired and every operation settled, the refused
	// retirement is not unfinished machine authority for reboot retirement or
	// reboot collection.
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	var pending int
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE project_id=$1 AND status IN('pending','running') AND desired_state->>'machine_id'=$2`, execProject, current.MachineID).Scan(&pending); e != nil || pending != 0 {
		t.Fatal("unsettled operations", pending, e)
	}
	if busy, e := rebootRetirementBusy(ctx, tx, execProject, current.MachineID); e != nil || busy {
		t.Fatal("refused retirement keeps reboot retirement busy", busy, e)
	}
	if busy, e := rebootCollectionBusy(ctx, tx, execProject, current.MachineID, ""); e != nil || busy {
		t.Fatal("refused retirement keeps reboot collection busy", busy, e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET result=NULL,retry_ownership=NULL,completed_at=NULL WHERE operation_id=$1`, q2.Command.OperationID); e == nil {
		t.Fatal("completed history rewritten")
	}
	tx.Rollback()
	if _, replayed, e = s.RefuseCheckpointResumeRetirement(ctx, cert, refusal); e != nil || !replayed {
		t.Fatal("historical refusal replay after completion", e)
	}
	if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, late); !errors.Is(e, ErrConflict) {
		t.Fatal("completed retirement refused", e)
	}
	// History is immutable.
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_resume_retirements SET refusal=NULL,completed_at=NULL WHERE operation_id=$1`, command.OperationID); e == nil {
		t.Fatal("refusal history rewritten")
	}
}

// Refused history of one attempt is bounded.
func TestRefusedResumeRetirementHistoryBounded(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "bounded-attempt")
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	pin := strings.Repeat("e", 64)
	for i := 0; i <= maxRefusedResumeRetirements; i++ {
		key := "retire-" + strings.Repeat("x", i+1)
		v, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, key, expected, pin, pin)
		if i == maxRefusedResumeRetirements {
			if !errors.Is(e, ErrConflict) {
				t.Fatal("unbounded refused history", e)
			}
			return
		}
		if e != nil {
			t.Fatal(i, e)
		}
		q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, v.ResumeRetirementCommand.SHA256())
		if e != nil {
			t.Fatal(e)
		}
		refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: q.Command, RequestSHA256: q.SHA256(), Reason: hostruntime.ResumeRetirementRefusedSession, RefusedAt: q.IssuedAt}
		if i%2 == 1 {
			refusal.Reason = hostruntime.ResumeRetirementRefusedProvenance
		}
		if _, _, e = s.RefuseCheckpointResumeRetirement(ctx, cert, refusal); e != nil {
			t.Fatal(i, e)
		}
	}
}

// CKP-103 review (SEC-61/SEC-64/SEC-67): another node, or a never-enrolled
// certificate, naming the victim's real refusal is refused before the
// project quota lock that the victim's own node waits for, and changes
// nothing: the retirement stays admitted, unsettled and current.
func TestRefuseResumeRetirementRefusesForeignCertificateBeforeLocks(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "foreign-refusal")
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &r.SuspendReceipt.SourceExit, Resume: &identity}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	pin := strings.Repeat("e", 64)
	admitted, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "retire-foreign", expected, strings.Repeat("d", 64), pin)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, r.ID, admitted.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: q.Command, RequestSHA256: q.SHA256(), Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: q.IssuedAt.Add(time.Millisecond)}
	before := retirementHolds(ctx, t, db, current.MachineID, r.ID)
	other := crossNodeCert(t, db, ctx)
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, execProject); e != nil {
		t.Fatal(e)
	}
	requireRefusedBeforeLock(t, ctx, "the project quota lock", cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"resume-retirement-refuse": func(c context.Context, x *x509.Certificate) error {
			_, _, e := s.RefuseCheckpointResumeRetirement(c, x, refusal)
			return e
		},
	})
	hold.Rollback()
	view, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, r.ID))
	if e != nil || view.State != "resume_retiring" || view.ResumeRetirementCommand == nil || view.ResumeRetirementCommand.SHA256() != q.Command.SHA256() {
		t.Fatal("a foreign certificate settled the retirement", view.State, e)
	}
	var settled bool
	if e = db.QueryRowContext(ctx, `SELECT refusal IS NOT NULL FROM checkpoint_resume_retirements WHERE operation_id=$1`, q.Command.OperationID).Scan(&settled); e != nil || settled {
		t.Fatal("refusal recorded for a foreign certificate", e)
	}
	if after := retirementHolds(ctx, t, db, current.MachineID, r.ID); after != before {
		t.Fatal("foreign refusal changed holds")
	}
	// The victim's own node still settles it.
	if v, _, e := s.RefuseCheckpointResumeRetirement(ctx, cert, refusal); e != nil || v.State != "resuming" {
		t.Fatal("own node settlement", e)
	}
}
