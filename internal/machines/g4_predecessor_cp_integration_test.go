//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// M5 gap G4b, control-plane side. The host side
// (TestG4FleetResumeUnderOwnerQuotaIsClaimedNeverLaunched, internal/hostruntime)
// leaves the attempt claimed, with its intent and without any copy, prepared or
// launched record: the helper's Resume fails at backend_start with
// ErrRecoveryRequired. These tests pin the CP state that follows, and the CP
// path the M5 runbook takes from it at F.3-F.5 and I (retirement, disposal,
// transition preparation and admission on the same checkpoint).

type g4Rows struct {
	desired, observed, current string
	generation                 int64
	checkpointState            string
	resumeOperation            string
	resumeReceipt              bool
	refusalProbe               bool
	refusalObservation         bool
	computeHeld, machineHeld   bool
	checkpointDiskMiB          int64
	resumeStatus               string
}

func g4ReadRows(t *testing.T, db *sql.DB, ctx context.Context, machine, resumeOperation string) g4Rows {
	t.Helper()
	var r g4Rows
	if e := db.QueryRowContext(ctx, `SELECT m.desired_state,m.observed_state,m.current_operation_id,m.generation,c.state,c.resume_operation_id,c.resume_receipt IS NOT NULL,c.refusal_probe IS NOT NULL,c.refusal_observation IS NOT NULL,
		EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=m.id AND released_at IS NULL AND compute_released_at IS NULL),
		EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=m.id AND released_at IS NULL),
		(SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=c.id AND released_at IS NULL),
		(SELECT status FROM operations WHERE id=$2)
		FROM machines m JOIN machine_checkpoints c ON c.machine_id=m.id WHERE m.id=$1`, machine, resumeOperation).Scan(&r.desired, &r.observed, &r.current, &r.generation, &r.checkpointState, &r.resumeOperation, &r.resumeReceipt, &r.refusalProbe, &r.refusalObservation, &r.computeHeld, &r.machineHeld, &r.checkpointDiskMiB, &r.resumeStatus); e != nil {
		t.Fatal("read G4 rows", e)
	}
	return r
}

// g4ClaimedAttempt drives the CP through F.3: the resume is admitted and
// authorized, the helper claims it and fails at backend_start, and the node's
// failure path asks the CP for a refusal probe. The helper cannot answer that
// probe for a claimed attempt (checkpointPreclaimProof requires source_exited
// revision 1), so no refusal observation is ever posted.
func g4ClaimedAttempt(t *testing.T, f transitionSource) (CheckpointOperation, checkpoint.Ownership) {
	t.Helper()
	s, db, ctx, cert, current := f.s, f.db, f.ctx, f.cert, f.resume
	cp, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); e != nil {
		t.Fatal("F.3 resume grant", e)
	}
	probe, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal("F.3 node failure path refusal probe", e)
	}
	// Even a node that forged a refusal from the claimed record (revision 2)
	// cannot turn the attempt into resume_refused: a refusal is pre-claim only.
	compat := probe.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	claimed := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: probe, RequestSHA256: probe.SHA256(), CurrentCompatibility: compat, SourceExit: cp.SuspendReceipt.SourceExit, OwnershipRevision: 2, ObservedAt: probe.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, claimed); !errors.Is(e, ErrInvalid) {
		t.Fatal("F.3 claimed attempt accepted as a pre-claim refusal", e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	// Exactly what observe-ownership.sh prints at F.3 for the claimed attempt.
	owner := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
	return cp, owner
}

func TestG4ClaimedNeverLaunchedResumeCPStateThroughTransitionAdmission(t *testing.T) {
	f := newTransitionSource(t, false)
	s, db, ctx, cert, current := f.s, f.db, f.ctx, f.cert, f.resume
	budget := current.Template.MemoryMiB + current.Template.DiskMiB + 64
	cp, owner := g4ClaimedAttempt(t, f)

	// F.3 pass definition (#483 review): desired running, observed resuming on
	// the resume operation, checkpoint resuming with that command and no
	// receipt, every reservation held.
	rows := g4ReadRows(t, db, ctx, current.MachineID, current.OperationID)
	if rows.desired != "running" || rows.observed != "resuming" || rows.current != current.OperationID || rows.generation != current.Generation {
		t.Fatalf("F.3 machine: %+v", rows)
	}
	if rows.checkpointState != "resuming" || rows.resumeOperation != current.OperationID || rows.resumeReceipt || rows.refusalObservation || !rows.refusalProbe {
		t.Fatalf("F.3 checkpoint: %+v", rows)
	}
	if !rows.computeHeld || rows.checkpointDiskMiB != 3*budget {
		t.Fatalf("F.3 reservations: %+v (budget %d)", rows, budget)
	}
	if rows.resumeStatus == "succeeded" || rows.resumeStatus == "failed" || rows.resumeStatus == "canceled" {
		t.Fatalf("F.3 resume operation settled: %+v", rows)
	}
	if cp.ResumeCommand.SHA256() != current.SHA256() {
		t.Fatal("F.3 checkpoint resume command")
	}
	// The node keeps receiving the same resume; nothing settles it but F.4.
	next, e := s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != cp.ID || next.State != "resuming" || next.ResumeCommand.SHA256() != current.SHA256() {
		t.Fatal("F.3 redelivery", e)
	}
	// ...and the CP keeps signing it after the probe (runbook F.3: each retry
	// stops at the helper's claim step, so the grant changes nothing).
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); e != nil {
		t.Fatal("F.3 redelivered resume no longer signed", e)
	}
	// Abort needs a pre-claim refusal observation, which a claimed attempt
	// never has: retirement is the only exit.
	if _, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "g4-abort"); !errors.Is(e, ErrConflict) {
		t.Fatal("F.3 claimed attempt aborted", e)
	}

	// Retirement admission requires exactly the F.3 state
	// (checkpointPrelaunchCurrent). Each perturbation is refused and restored.
	helperA := f.generation.HelperSHA256
	provenance := strings.Repeat("d", 64)
	for _, perturb := range []struct{ name, set, reset string }{
		{"observed running", `UPDATE machines SET observed_state='running' WHERE id=$1`, `UPDATE machines SET observed_state='resuming' WHERE id=$1`},
		{"desired suspended", `UPDATE machines SET desired_state='suspended' WHERE id=$1`, `UPDATE machines SET desired_state='running' WHERE id=$1`},
		{"compute released", `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, `UPDATE machine_reservations SET compute_released_at=NULL WHERE machine_id=$1`},
	} {
		if _, e = db.ExecContext(ctx, perturb.set, current.MachineID); e != nil {
			t.Fatal(perturb.name, e)
		}
		_, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-retire-"+strings.ReplaceAll(perturb.name, " ", "-"), owner, helperA, provenance)
		if !errors.Is(e, ErrConflict) {
			t.Fatalf("retirement admitted with %s: %v", perturb.name, e)
		}
		if _, e = db.ExecContext(ctx, perturb.reset, current.MachineID); e != nil {
			t.Fatal(perturb.name, e)
		}
	}
	// observed resume_refused is the other state the CP admits; this fault cannot reach it.
	if _, e = db.ExecContext(ctx, `UPDATE machines SET observed_state='resume_refused' WHERE id=$1`, current.MachineID); e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = checkpointPrelaunchCurrent(ctx, tx, cp); e != nil {
		t.Fatal("resume_refused not admissible", e)
	}
	tx.Rollback()
	if _, e = db.ExecContext(ctx, `UPDATE machines SET observed_state='resuming' WHERE id=$1`, current.MachineID); e != nil {
		t.Fatal(e)
	}
	if after := g4ReadRows(t, db, ctx, current.MachineID, current.OperationID); after != rows {
		t.Fatalf("perturbations not restored: %+v != %+v", after, rows)
	}

	// F.4: admission (shapebox user checkpoint-resume-retire). The CP issues a
	// version 1 command whatever the helper's policy version is; under G2's v2
	// policy the helper resolves historical_provenance_sha256 to its protected
	// current capture. The CP binds both digests verbatim.
	retiring, replay, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-retire", owner, helperA, provenance)
	if e != nil || replay {
		t.Fatal("F.4 retirement admission", e)
	}
	command := *retiring.ResumeRetirementCommand
	if command.Version != 1 || command.HistoricalHelperSHA256 != helperA || command.HistoricalProvenanceSHA256 != provenance || command.Resume.SHA256() != current.CheckpointResume.SHA256() || checkpoint.OwnershipSHA256(command.ExpectedOwnership) != checkpoint.OwnershipSHA256(owner) {
		t.Fatal("F.4 retirement command binding")
	}
	// Delivery (checkpoint_transition_delivery.py PHASE=resume-retirement)
	// requires /v1/nodes/checkpoints/next to return this checkpoint retiring
	// with the command hash shapebox checkpoint command-hash printed.
	next, e = s.NextCheckpoint(ctx, cert)
	if e != nil || next == nil || next.ID != cp.ID || next.State != "resume_retiring" || next.ResumeRetirementCommand == nil || next.ResumeRetirementCommand.SHA256() != command.SHA256() {
		t.Fatal("F.4 retirement delivery", e)
	}
	// Admission fences the claimed attempt: no further resume grant or probe.
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("F.4 fenced attempt still signed", e)
	}
	if _, _, e = s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("F.4 fenced attempt still probed", e)
	}
	if rows = g4ReadRows(t, db, ctx, current.MachineID, current.OperationID); rows.desired != "running" || rows.observed != "resuming" || !rows.computeHeld || rows.checkpointState != "resume_retiring" {
		t.Fatalf("F.4 admission released holds: %+v", rows)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, cp.ID, command.SHA256())
	if e != nil {
		t.Fatal("F.4 prepare", e)
	}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: command, Preparation: prep}); e != nil {
		t.Fatal("F.4 authorize", e)
	}
	// The never-launched attempt left no copy: the helper retains nothing.
	receipt := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: command, FenceSHA256: command.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, RetainedDiskMiB: 0, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	retired, replay, e := s.CompleteCheckpointResumeRetirement(ctx, cert, receipt)
	if e != nil || replay {
		t.Fatal("F.4 receipt", e)
	}
	o := retired.RetryOwnership
	if retired.State != "resume_retryable" || o == nil || o.Version != 2 || o.Phase != "resume_retryable" || o.Revision != 3 || len(o.RetiredAttempts) != 1 || o.RetiredAttempts[0].SHA256() != receipt.StoreRetirement().SHA256() || o.RetiredAttempts[0].Resume != current.CheckpointResume.ResumeIdentity() {
		t.Fatalf("F.4 retry ownership: %+v", o)
	}
	rows = g4ReadRows(t, db, ctx, current.MachineID, current.OperationID)
	if rows.desired != "suspended" || rows.observed != "suspended" || rows.current != current.OperationID || rows.checkpointState != "resume_retryable" || rows.computeHeld || !rows.machineHeld || rows.checkpointDiskMiB != 3*budget || rows.resumeStatus != "canceled" {
		t.Fatalf("F.4 settled rows: %+v", rows)
	}
	var retireStatus string
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, command.OperationID).Scan(&retireStatus); e != nil || retireStatus != "succeeded" {
		t.Fatal("F.4 retirement operation", retireStatus, e)
	}
	if next, e = s.NextCheckpoint(ctx, cert); e != nil || next != nil {
		t.Fatal("F.4 settled checkpoint still delivered", e)
	}

	// F.5: disposal of the retired attempt's copy, before the handoff.
	disposal, replay, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-dispose", command.OperationID)
	if e != nil || replay || disposal.ReservationKind != "checkpoint_initial" || disposal.CopyDiskMiB != budget || disposal.ResumeOperationID != current.OperationID {
		t.Fatal("F.5 disposal admission", disposal.ReservationKind, disposal.CopyDiskMiB, e)
	}
	nextDisposal, e := s.NextCheckpointResumeDisposal(ctx, cert)
	if e != nil || nextDisposal == nil || nextDisposal.OperationID != disposal.OperationID || nextDisposal.Command.SHA256() != disposal.Command.SHA256() {
		t.Fatal("F.5 disposal delivery", e)
	}
	dq, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, disposal.OperationID, disposal.Command.SHA256())
	if e != nil {
		t.Fatal("F.5 prepare", e)
	}
	dprep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: disposal.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("6", 32), InventorySHA256: strings.Repeat("7", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: disposal.Command, Preparation: dprep}); e != nil {
		t.Fatal("F.5 authorize", e)
	}
	dresult := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: disposal.Command, Preparation: dprep, QuarantineSHA256: receipt.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: budget, CompletedAt: dprep.PreparedAt.Add(time.Microsecond)}
	if _, replay, e = s.CompleteCheckpointResumeDisposal(ctx, cert, dresult); e != nil || replay {
		t.Fatal("F.5 receipt", e)
	}
	rows = g4ReadRows(t, db, ctx, current.MachineID, current.OperationID)
	if rows.desired != "suspended" || rows.observed != "suspended" || rows.checkpointState != "resume_retryable" || rows.checkpointDiskMiB != 2*budget || !rows.machineHeld {
		t.Fatalf("F.5 holds: attempt copy released, source checkpoint held: %+v", rows)
	}
	if nextDisposal, e = s.NextCheckpointResumeDisposal(ctx, cert); e != nil || nextDisposal != nil {
		t.Fatal("F.5 completed disposal still delivered", e)
	}

	// H: the handoff and target qualification, then I: transition preparation,
	// node acceptance and admission on the same checkpoint.
	p, ev, artifact := f.target(t, retired)
	if ev.CheckpointID != cp.ID || ev.ExpectedOwnershipSHA256 != checkpoint.OwnershipSHA256(*o) {
		t.Fatal("I evidence does not bind the retired ownership")
	}
	if e = s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "g4-policy", p); e != nil {
		t.Fatal("I policy", e)
	}
	preparation, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, current.MachineID, "g4-prepare", p.PolicyID, artifact, ev)
	if e != nil || replay {
		t.Fatal("I preparation on the G4 predecessor", e)
	}
	if accepted, e := s.AcceptCheckpointTransitionPreparation(ctx, cert, preparation.ID, ev.SHA256()); e != nil || accepted.AcceptedAt == nil {
		t.Fatal("I node acceptance", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, current.Template.EffectiveRuntimeProfile().SHA256(), current.NodeID); e != nil {
		t.Fatal(e)
	}
	admitted, replay, e := s.AdmitCheckpointTransition(ctx, "operator", execProject, current.MachineID, "g4-admit", preparation.ID)
	if e != nil || replay {
		t.Fatal("I transition admission on the G4 predecessor", e)
	}
	wantOperatorAdmissions(t, ctx, db, "machine.checkpoint-transition", "operator", false)
	events := auditCount(t, ctx, db)
	if again, replay, e := s.AdmitCheckpointTransition(ctx, "operator", execProject, current.MachineID, "g4-admit", preparation.ID); e != nil || !replay || again.Command.OperationID != admitted.Command.OperationID {
		t.Fatal("transition admission replay", replay, e)
	}
	if auditCount(t, ctx, db) != events {
		t.Fatal("replayed transition admission recorded an event")
	}
	tc := admitted.Command.CheckpointTransition
	if admitted.CheckpointID != cp.ID || admitted.Command.Version != 7 || tc == nil || admitted.Command.PreviousOperationID != current.OperationID || admitted.Command.Generation != current.Generation+1 || admitted.Command.NodeGeneration != ev.TargetNodeGenerationSHA256 {
		t.Fatal("I transition command")
	}
	if checkpoint.OwnershipSHA256(tc.PriorOwnership) != checkpoint.OwnershipSHA256(*o) || tc.Identity.PreviousRetirementSHA256 != receipt.StoreRetirement().SHA256() || tc.Proof.PriorRevision != o.Revision {
		t.Fatal("I transition does not succeed the G4 retirement")
	}
	rows = g4ReadRows(t, db, ctx, current.MachineID, admitted.Command.OperationID)
	var debt int64
	if e = db.QueryRowContext(ctx, `SELECT additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1`, admitted.Command.OperationID).Scan(&debt); e != nil {
		t.Fatal(e)
	}
	if rows.desired != "running" || rows.observed != "resuming" || rows.current != admitted.Command.OperationID || rows.checkpointState != "transitioning" || !rows.computeHeld || rows.checkpointDiskMiB != 2*budget || debt != budget {
		t.Fatalf("I admission rows: %+v debt %d", rows, debt)
	}
}

// The runbook's "preparation refuses while a disposal is pending" (F.5),
// derived from the code: a disposal whose execution window is still live
// blocks preparation (transitionPendingPredecessorDisposals), and after the
// handoff the current-helper disposal can no longer be prepared (disposalFresh
// binds the resume's node generation), so F.5 must finish before H. The
// receipt of an execution authorized before H is still accepted.
func TestG4PredecessorLiveDisposalBlocksTransitionPreparation(t *testing.T) {
	f := newTransitionSource(t, false)
	s, ctx, cert, current := f.s, f.ctx, f.cert, f.resume
	cp, owner := g4ClaimedAttempt(t, f)
	retired := g4Retire(t, f, cp, owner)
	disposal, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-dispose", retired.ResumeRetirementCommand.OperationID)
	if e != nil {
		t.Fatal("disposal admission", e)
	}
	dq, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, disposal.OperationID, disposal.Command.SHA256())
	if e != nil {
		t.Fatal("disposal prepare", e)
	}
	dprep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: disposal.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("6", 32), InventorySHA256: strings.Repeat("7", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: disposal.Command, Preparation: dprep}); e != nil {
		t.Fatal("disposal authorize", e)
	}
	p, ev, artifact := f.target(t, retired)
	if _, _, e = s.PrepareCheckpointResumeDisposal(ctx, cert, disposal.OperationID, disposal.Command.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("current-helper disposal prepared after the generation changed", e)
	}
	if e = s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "g4-policy", p); e != nil {
		t.Fatal(e)
	}
	prepare := func(key string) error {
		_, _, err := s.PrepareCheckpointTransition(ctx, "admin", execProject, current.MachineID, key, p.PolicyID, artifact, ev)
		return err
	}
	if e = prepare("g4-live"); !errors.Is(e, ErrConflict) {
		t.Fatal("preparation admitted over a live disposal execution", e)
	}
	dresult := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: disposal.Command, Preparation: dprep, QuarantineSHA256: retired.ResumeRetirementReceipt.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: disposal.CopyDiskMiB, CompletedAt: dprep.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, dresult); e != nil {
		t.Fatal("pre-handoff disposal receipt", e)
	}
	if e = prepare("g4-settled"); e != nil {
		t.Fatal("preparation after the disposal receipt", e)
	}
}

// TestG4AdmittedUnexecutedDisposalDoesNotBlockPreparation pins the other half:
// an admitted disposal that never executed is not pending for preparation (it
// is later settled as a predecessor disposal by the target helper).
func TestG4AdmittedUnexecutedDisposalDoesNotBlockPreparation(t *testing.T) {
	f := newTransitionSource(t, false)
	s, ctx, current := f.s, f.ctx, f.resume
	cp, owner := g4ClaimedAttempt(t, f)
	retired := g4Retire(t, f, cp, owner)
	if _, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-dispose", retired.ResumeRetirementCommand.OperationID); e != nil {
		t.Fatal("disposal admission", e)
	}
	p, ev, artifact := f.target(t, retired)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "g4-policy", p); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, current.MachineID, "g4-unexecuted", p.PolicyID, artifact, ev); e != nil {
		t.Fatal("preparation refused over an unexecuted disposal", e)
	}
}

// g4Retire is F.4 without its assertions: admission from the F.3 ownership
// with the helper-A digest, node preparation, authorization and receipt.
func g4Retire(t *testing.T, f transitionSource, cp CheckpointOperation, owner checkpoint.Ownership) CheckpointOperation {
	t.Helper()
	s, ctx, cert, current := f.s, f.ctx, f.cert, f.resume
	r, _, e := s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, "g4-retire", owner, f.generation.HelperSHA256, strings.Repeat("d", 64))
	if e != nil {
		t.Fatal("retirement admission", e)
	}
	command := *r.ResumeRetirementCommand
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, cp.ID, command.SHA256())
	if e != nil {
		t.Fatal("retirement prepare", e)
	}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: command, Preparation: prep}); e != nil {
		t.Fatal("retirement authorize", e)
	}
	receipt := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: command, FenceSHA256: command.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	r, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, receipt)
	if e != nil {
		t.Fatal("retirement receipt", e)
	}
	return r
}
