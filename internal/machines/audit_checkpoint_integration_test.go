//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The fixture's host boot ID and guest boot ID: free text from the node
// that must never reach the chain.
const (
	auditHostBoot  = "01234567-89ab-cdef-0123-456789abcdee"
	auditGuestBoot = "01234567-89ab-cdef-0123-456789abcdef"
)

func auditCompat() checkpoint.Compatibility {
	h := strings.Repeat("e", 64)
	return checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: auditHostBoot, HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
}

// auditDiscover completes the discovery of the discovering checkpoint r and
// returns the suspending checkpoint and the suspend receipt the node would
// post for it.
func auditDiscover(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, source Command, r CheckpointOperation) (CheckpointOperation, hostruntime.SuspendResult) {
	t.Helper()
	compat := auditCompat()
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt}
	r, _, e := s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("e", 64)
	sc := *r.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.OperationID, CommandSHA256: source.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if !result.ValidFor(sc) {
		t.Fatal("suspend receipt fixture")
	}
	return r, result
}

// auditResumeResult is the resume receipt the node would post for the
// resume command current.
func auditResumeResult(t *testing.T, current Command) hostruntime.ResumeResult {
	t.Helper()
	rc := *current.CheckpointResume
	report := runtimeReport(current, "running", true)
	shape := rc.Manifest.Resources
	report.Status.StartedAt = rc.IssuedAt
	report.Status.ProfileSHA256 = rc.ProfileSHA256
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
	report.Status.Evidence.GuestBootID = report.Status.GuestBootID
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: auditHostBoot, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if !resumed.ValidFor(rc) {
		t.Fatal("resume receipt fixture")
	}
	return resumed
}

// receiptDigest is the hex SHA-256 of the receipt as the node posts it.
func receiptDigest(t *testing.T, v any) string {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// userAdmission is the expected row of a user's accepted admission in a
// store test (no HTTP request: no auth session, no request ID).
func userAdmission(actor, project, target, operation string, details map[string]string) registrationEvent {
	return registrationEvent{ActorKind: "user", ActorID: actor, Authn: "none", Outcome: "accepted", Project: project, TargetID: target, Operation: operation, Details: details}
}

// nodeCompletion is the expected row of a node's completion event: the
// node under its certificate fingerprint, settling operation with the
// receipt whose SHA-256 is receipt.
func nodeCompletion(node, project, target, operation, receipt string) registrationEvent {
	return registrationEvent{ActorKind: "node", ActorID: node, Authn: "node_mtls", Outcome: "succeeded", Project: project, TargetID: target, Operation: operation, Fingerprint: 32, Details: map[string]string{"receipt_sha256": receipt}}
}

func countRows(t *testing.T, ctx context.Context, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// holdAuditHead holds the chain head past a 200 ms lock timeout until the
// returned function is called.
func holdAuditHead(t *testing.T, ctx context.Context, db *sql.DB) func() {
	t.Helper()
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		_ = holder.Rollback()
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	return func() {
		audit.Configure(audit.Recorder{})
		_ = holder.Rollback()
	}
}

// SEC-07 S4: a RAM checkpoint suspend and resume recorded no chained event
// (design §1.4; the issuer was only a state column). Each admission now
// records machine.suspend or machine.resume with the user, the machine, the
// operation and the checkpoint, and the node receipt that settles it records
// the completion (§4.1) with the node, its certificate fingerprint and the
// receipt digest. Refusals, conflicts and exact replays of the admission and
// of the receipt record nothing; no key, boot ID or grant reaches the chain.
func TestAuditSuspendAndResumeWithCompletions(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	const suspendKey, resumeKey = "suspend-key-not-in-chain", "resume-key-not-in-chain"
	if _, _, e := s.Suspend(ctx, "viewer", execProject, c.MachineID, "viewer-key"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer suspend", e)
	}
	wantEvents(t, ctx, db, "machine.suspend")

	r, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, suspendKey)
	if e != nil || replay {
		t.Fatal(r, replay, e)
	}
	suspendOp := r.Discovery.Source.SuspendOperationID
	if suspendOp == "" || r.ID == "" {
		t.Fatal("suspend identity", r)
	}
	suspend := userAdmission("operator", execProject, c.MachineID, suspendOp, map[string]string{"checkpoint_id": r.ID})
	wantEvents(t, ctx, db, "machine.suspend", suspend)
	if again, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, suspendKey); e != nil || !replay || again.ID != r.ID {
		t.Fatal("suspend replay", replay, e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, c.MachineID, "second-suspend"); e == nil {
		t.Fatal("second suspend of a suspending machine admitted")
	}
	wantEvents(t, ctx, db, "machine.suspend", suspend)

	r, result := auditDiscover(t, s, ctx, cert, c, r)
	suspendGrant, e := s.AuthorizeSuspend(ctx, cert, r.ID, r.SuspendCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	// Discovery and the suspend authorization are steps, not completions.
	wantEvents(t, ctx, db, "machine.suspend", suspend)
	if _, replay, e = s.CompleteSuspend(ctx, cert, result); e != nil || replay {
		t.Fatal("suspend receipt", replay, e)
	}
	suspended := nodeCompletion(c.NodeID, execProject, c.MachineID, suspendOp, receiptDigest(t, result))
	wantEvents(t, ctx, db, "machine.suspend", suspend, suspended)
	if _, replay, e = s.CompleteSuspend(ctx, cert, result); e != nil || !replay {
		t.Fatal("suspend receipt replay", replay, e)
	}
	wantEvents(t, ctx, db, "machine.suspend", suspend, suspended)

	if _, _, e = s.Resume(ctx, "viewer", execProject, c.MachineID, "viewer-key"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer resume", e)
	}
	wantEvents(t, ctx, db, "machine.resume")
	resumed, replay, e := s.Resume(ctx, "operator", execProject, c.MachineID, resumeKey)
	if e != nil || replay || resumed.ResumeCommand == nil {
		t.Fatal(replay, e)
	}
	current := *resumed.ResumeCommand
	resume := userAdmission("operator", execProject, c.MachineID, current.OperationID, map[string]string{"checkpoint_id": r.ID, "retry": "false"})
	wantEvents(t, ctx, db, "machine.resume", resume)
	if _, replay, e = s.Resume(ctx, "operator", execProject, c.MachineID, resumeKey); e != nil || !replay {
		t.Fatal("resume replay", replay, e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, c.MachineID, "second-resume"); e == nil {
		t.Fatal("second resume of a resuming machine admitted")
	}
	wantEvents(t, ctx, db, "machine.resume", resume)

	resumeGrant, e := s.AuthorizeResume(ctx, cert, r.ID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	receipt := auditResumeResult(t, current)
	if _, replay, e = s.CompleteResume(ctx, cert, receipt); e != nil || replay {
		t.Fatal("resume receipt", replay, e)
	}
	done := nodeCompletion(c.NodeID, execProject, c.MachineID, current.OperationID, receiptDigest(t, receipt))
	wantEvents(t, ctx, db, "machine.resume", resume, done)
	if _, replay, e = s.CompleteResume(ctx, cert, receipt); e != nil || !replay {
		t.Fatal("resume receipt replay", replay, e)
	}
	wantEvents(t, ctx, db, "machine.resume", resume, done)
	wantEvents(t, ctx, db, "machine.suspend", suspend, suspended)
	for _, action := range []string{"machine.suspend", "machine.resume"} {
		noAuditMention(t, ctx, db, action, suspendKey, resumeKey, "second-", "viewer", auditHostBoot, auditGuestBoot, suspendGrant.Signature, resumeGrant.Signature, current.AssignmentID)
	}
}

// The idle controller suspends on the policy issuer's behalf, so its event
// names the system component as the actor, the reason (idle) and the
// issuer in details; a later pass over the suspended machine records
// nothing. A wake is a resume by the user whose access triggered it, under
// that user's session, with reason wake: a capacity refusal records
// nothing, and eight concurrent wakes admit one resume with exactly one
// event.
func TestAuditIdleSuspendAndWake(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend")
	if _, e := db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1`, c.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	suspendOp := r.Discovery.Source.SuspendOperationID
	idle := registrationEvent{ActorKind: "system", ActorID: IdleController, Authn: "none", Outcome: "accepted", Reason: "idle", Project: execProject, TargetID: c.MachineID, Operation: suspendOp, Details: map[string]string{"checkpoint_id": r.ID, "issuer_id": p.User.ID}}
	wantEvents(t, ctx, db, "machine.suspend", idle)
	if e = s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend", idle)

	r, result := auditDiscover(t, s, ctx, cert, c, r)
	if _, _, e = s.CompleteSuspend(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend", idle, nodeCompletion(c.NodeID, execProject, c.MachineID, suspendOp, receiptDigest(t, result)))

	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	if denied, e := s.Wake(ctx, p, execProject, c.MachineID); e != nil || denied.Status != "capacity_unavailable" {
		t.Fatal(denied, e)
	}
	wantEvents(t, ctx, db, "machine.resume")
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=false WHERE node_id=$1`, c.NodeID); e != nil {
		t.Fatal(e)
	}
	type answer struct {
		r WakeResult
		e error
	}
	answers := make(chan answer, 8)
	gate := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() { <-gate; w, e := s.Wake(ctx, p, execProject, c.MachineID); answers <- answer{w, e} }()
	}
	close(gate)
	op := ""
	for i := 0; i < 8; i++ {
		a := <-answers
		if a.e != nil || a.r.Status != "resuming" || a.r.Checkpoint == nil || a.r.Checkpoint.ResumeCommand == nil {
			t.Fatal(a.r, a.e)
		}
		if op == "" {
			op = a.r.Checkpoint.ResumeCommand.OperationID
		}
		if a.r.Checkpoint.ResumeCommand.OperationID != op {
			t.Fatal("multiple wake operations")
		}
	}
	wake := registrationEvent{ActorKind: "user", ActorID: p.User.ID, Authn: "session", Session: p.SessionID, Outcome: "accepted", Reason: "wake", Project: execProject, TargetID: c.MachineID, Operation: op, Details: map[string]string{"checkpoint_id": r.ID, "retry": "false"}}
	wantEvents(t, ctx, db, "machine.resume", wake)
	noAuditMention(t, ctx, db, "machine.resume", "idle-wake:", auditHostBoot, auditGuestBoot)
	noAuditMention(t, ctx, db, "machine.suspend", "idle-suspend:", auditHostBoot, auditGuestBoot)
}

// A dispatched publication cancel is admitted by the user and settles on
// the node's release receipt after the drain (design §4.1). The drain
// records nothing; the release records the completion with the node, its
// certificate fingerprint and the receipt digest, linked by the cancel
// operation; its replay records nothing.
func TestAuditPublicationCancelCompletion(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	canceled, _, e := s.CancelPublication(ctx, "operator", "project", p.ID, "cancel")
	if e != nil || canceled.State != "canceling" {
		t.Fatal(canceled, e)
	}
	admission := userAdmission("operator", "project", p.ID, canceled.CancelOperationID, map[string]string{"publication_operation_id": p.OperationID})
	wantEvents(t, ctx, db, "publication.cancel", admission)
	cancellation, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found {
		t.Fatal("discover", e)
	}
	if _, replay, e := s.CompletePublicationDrain(ctx, cert, cancellation); e != nil || replay {
		t.Fatal("drain", replay, e)
	}
	wantEvents(t, ctx, db, "publication.cancel", admission)
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}
	if _, replay, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil || replay {
		t.Fatal("release", replay, e)
	}
	released := nodeCompletion(c.NodeID, "project", p.ID, canceled.CancelOperationID, receiptDigest(t, receipt))
	wantEvents(t, ctx, db, "publication.cancel", admission, released)
	if _, replay, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil || !replay {
		t.Fatal("release replay", replay, e)
	}
	wantEvents(t, ctx, db, "publication.cancel", admission, released)
}

// Fail closed (design §4.1, Q11): with the chain head held past the lock
// timeout, each suspend and resume admission and each settling receipt
// fails with audit.ErrHeadBusy and commits nothing: no operation, no
// checkpoint, no state change and no event. The client's retry of the same
// request then commits once with exactly one event.
func TestAuditSuspendResumeFailClosedOnHeldHead(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	release := holdAuditHead(t, ctx, db)
	if _, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "busy-suspend"); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("suspend on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT (SELECT count(*) FROM operations WHERE action='machine.suspend')+(SELECT count(*) FROM machine_checkpoints)+(SELECT count(*) FROM machines WHERE id=$1 AND desired_state<>'running')`, c.MachineID); n != 0 {
		t.Fatal("suspend committed without its event", n)
	}
	wantEvents(t, ctx, db, "machine.suspend")
	r, replay, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "busy-suspend")
	if e != nil || replay {
		t.Fatal("suspend retry", replay, e)
	}
	suspend := userAdmission("operator", execProject, c.MachineID, r.Discovery.Source.SuspendOperationID, map[string]string{"checkpoint_id": r.ID})
	wantEvents(t, ctx, db, "machine.suspend", suspend)

	r, result := auditDiscover(t, s, ctx, cert, c, r)
	release = holdAuditHead(t, ctx, db)
	if _, _, e = s.CompleteSuspend(ctx, cert, result); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("suspend receipt on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT count(*) FROM machine_checkpoints k JOIN operations o ON o.id=k.suspend_operation_id WHERE k.id=$1 AND k.state='suspending' AND k.suspend_receipt IS NULL AND o.status<>'succeeded' AND NOT EXISTS(SELECT 1 FROM machine_reservations m WHERE m.machine_id=k.machine_id AND m.compute_released_at IS NOT NULL)`, r.ID); n != 1 {
		t.Fatal("suspend receipt settled without its event", n)
	}
	wantEvents(t, ctx, db, "machine.suspend", suspend)
	if _, replay, e = s.CompleteSuspend(ctx, cert, result); e != nil || replay {
		t.Fatal("suspend receipt retry", replay, e)
	}
	wantEvents(t, ctx, db, "machine.suspend", suspend, nodeCompletion(c.NodeID, execProject, c.MachineID, r.Discovery.Source.SuspendOperationID, receiptDigest(t, result)))

	release = holdAuditHead(t, ctx, db)
	if _, _, e = s.Resume(ctx, "operator", execProject, c.MachineID, "busy-resume"); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("resume on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT (SELECT count(*) FROM operations WHERE action='machine.resume')+(SELECT count(*) FROM checkpoint_resume_attempts)+(SELECT count(*) FROM machine_checkpoints WHERE id=$1 AND state<>'suspended')`, r.ID); n != 0 {
		t.Fatal("resume committed without its event", n)
	}
	wantEvents(t, ctx, db, "machine.resume")
	resumed, replay, e := s.Resume(ctx, "operator", execProject, c.MachineID, "busy-resume")
	if e != nil || replay {
		t.Fatal("resume retry", replay, e)
	}
	current := *resumed.ResumeCommand
	resume := userAdmission("operator", execProject, c.MachineID, current.OperationID, map[string]string{"checkpoint_id": r.ID, "retry": "false"})
	wantEvents(t, ctx, db, "machine.resume", resume)

	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	receipt := auditResumeResult(t, current)
	release = holdAuditHead(t, ctx, db)
	if _, _, e = s.CompleteResume(ctx, cert, receipt); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("resume receipt on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT count(*) FROM machine_checkpoints k JOIN operations o ON o.id=k.resume_operation_id WHERE k.id=$1 AND k.state='resuming' AND k.resume_receipt IS NULL AND o.status<>'succeeded' AND NOT EXISTS(SELECT 1 FROM machine_runtime_observations WHERE operation_id=o.id)`, r.ID); n != 1 {
		t.Fatal("resume receipt settled without its event", n)
	}
	wantEvents(t, ctx, db, "machine.resume", resume)
	if _, replay, e = s.CompleteResume(ctx, cert, receipt); e != nil || replay {
		t.Fatal("resume receipt retry", replay, e)
	}
	wantEvents(t, ctx, db, "machine.resume", resume, nodeCompletion(c.NodeID, execProject, c.MachineID, current.OperationID, receiptDigest(t, receipt)))
}

// The idle controller and the wake fail closed too: with the head held,
// the reconciler pass returns audit.ErrHeadBusy with no checkpoint, and the
// wake returns it with no resume. The next pass and the retried wake each
// commit once with one event.
func TestAuditIdleAndWakeFailClosedOnHeldHead(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	release := holdAuditHead(t, ctx, db)
	if e := s.ReconcileIdle(ctx); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("idle pass on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT (SELECT count(*) FROM operations WHERE action='machine.suspend')+(SELECT count(*) FROM machine_checkpoints)+(SELECT count(*) FROM machine_idle_policies WHERE machine_id=$1 AND suspension_reason='idle')`, c.MachineID); n != 0 {
		t.Fatal("idle suspend committed without its event", n)
	}
	wantEvents(t, ctx, db, "machine.suspend")
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1`, c.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend", registrationEvent{ActorKind: "system", ActorID: IdleController, Authn: "none", Outcome: "accepted", Reason: "idle", Project: execProject, TargetID: c.MachineID, Operation: r.Discovery.Source.SuspendOperationID, Details: map[string]string{"checkpoint_id": r.ID, "issuer_id": p.User.ID}})
	r, result := auditDiscover(t, s, ctx, cert, c, r)
	if _, _, e = s.CompleteSuspend(ctx, cert, result); e != nil {
		t.Fatal(e)
	}

	release = holdAuditHead(t, ctx, db)
	if _, e = s.Wake(ctx, p, execProject, c.MachineID); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("wake on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT (SELECT count(*) FROM operations WHERE action='machine.resume')+(SELECT count(*) FROM machine_idle_policies WHERE machine_id=$1 AND wake_operation_id IS NOT NULL)`, c.MachineID); n != 0 {
		t.Fatal("wake committed without its event", n)
	}
	wantEvents(t, ctx, db, "machine.resume")
	w, e := s.Wake(ctx, p, execProject, c.MachineID)
	if e != nil || w.Status != "resuming" || w.Checkpoint == nil {
		t.Fatal("wake retry", w, e)
	}
	wantEvents(t, ctx, db, "machine.resume", registrationEvent{ActorKind: "user", ActorID: p.User.ID, Authn: "session", Session: p.SessionID, Outcome: "accepted", Reason: "wake", Project: execProject, TargetID: c.MachineID, Operation: w.Checkpoint.ResumeCommand.OperationID, Details: map[string]string{"checkpoint_id": r.ID, "retry": "false"}})
}

// A dispatched cancel's release receipt fails closed: with the head held it
// returns audit.ErrHeadBusy and the publication stays canceling with its
// holds; the node's retry of the same receipt settles it with its event.
func TestAuditPublicationCancelReleaseFailsClosedOnHeldHead(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	canceled, _, e := s.CancelPublication(ctx, "operator", "project", p.ID, "cancel")
	if e != nil {
		t.Fatal(e)
	}
	cancellation, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found {
		t.Fatal("discover", e)
	}
	if _, _, e = s.CompletePublicationDrain(ctx, cert, cancellation); e != nil {
		t.Fatal(e)
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}
	release := holdAuditHead(t, ctx, db)
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); !errors.Is(e, audit.ErrHeadBusy) {
		release()
		t.Fatal("release on a held head", e)
	}
	release()
	if n := countRows(t, ctx, db, `SELECT count(*) FROM snapshot_publications p JOIN snapshot_publication_cancellations x ON x.publication_id=p.id JOIN operations o ON o.id=$2 WHERE p.id=$1 AND p.state='canceling' AND x.release_sha256 IS NULL AND o.status<>'succeeded'`, p.ID, canceled.CancelOperationID); n != 1 {
		t.Fatal("release settled without its event", n)
	}
	admission := userAdmission("operator", "project", p.ID, canceled.CancelOperationID, map[string]string{"publication_operation_id": p.OperationID})
	wantEvents(t, ctx, db, "publication.cancel", admission)
	if _, replay, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil || replay {
		t.Fatal("release retry", replay, e)
	}
	wantEvents(t, ctx, db, "publication.cancel", admission, nodeCompletion(c.NodeID, "project", p.ID, canceled.CancelOperationID, receiptDigest(t, receipt)))
}

// A discovery cancel returns an idle-suspended machine to running on the
// same start operation, so the controller's next pass replays its
// idle-suspend admission: the replay records nothing. The cancel records
// its own checkpoint.discovery.cancel event.
func TestAuditIdleSuspendReplayRecordsNothing(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `WITH interval_update AS(UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1) UPDATE machine_idle_policies SET last_activity_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1`, c.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	idle := registrationEvent{ActorKind: "system", ActorID: IdleController, Authn: "none", Outcome: "accepted", Reason: "idle", Project: execProject, TargetID: c.MachineID, Operation: r.Discovery.Source.SuspendOperationID, Details: map[string]string{"checkpoint_id": r.ID, "issuer_id": p.User.ID}}
	wantEvents(t, ctx, db, "machine.suspend", idle)
	if _, _, e = s.CancelCheckpointDiscovery(ctx, "operator", execProject, r.ID, "cancel-discovery"); e != nil {
		t.Fatal(e)
	}
	if n := countRows(t, ctx, db, `SELECT count(*) FROM machines WHERE id=$1 AND desired_state='running' AND current_operation_id=$2`, c.MachineID, c.OperationID); n != 1 {
		t.Fatal("cancel did not return the machine to running", n)
	}
	if e = s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	if n := countRows(t, ctx, db, `SELECT count(*) FROM operations WHERE action='machine.suspend'`); n != 1 {
		t.Fatal("the idle pass admitted a new suspend instead of replaying", n)
	}
	wantEvents(t, ctx, db, "machine.suspend", idle)
}

// A resume that retries a retired attempt records details.retry true; the
// retired attempt's own admission keeps retry false, and the retry's exact
// replay records nothing.
func TestAuditResumeRetryRecordsRetry(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	first, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "first-attempt")
	disposalRetireAttempt(t, s, db, ctx, cert, first, "retire-first")
	retry, replay, e := s.Resume(ctx, "operator", execProject, start.MachineID, "retry-attempt")
	if e != nil || replay || retry.ResumeCommand == nil || retry.ResumeCommand.CheckpointResume == nil || retry.ResumeCommand.CheckpointResume.RetryOwnership == nil {
		t.Fatal("retry admission", replay, e)
	}
	events := []registrationEvent{
		userAdmission("operator", execProject, start.MachineID, first.OperationID, map[string]string{"checkpoint_id": retry.ID, "retry": "false"}),
		userAdmission("operator", execProject, start.MachineID, retry.ResumeCommand.OperationID, map[string]string{"checkpoint_id": retry.ID, "retry": "true"}),
	}
	wantEvents(t, ctx, db, "machine.resume", events...)
	if _, replay, e = s.Resume(ctx, "operator", execProject, start.MachineID, "retry-attempt"); e != nil || !replay {
		t.Fatal("retry replay", replay, e)
	}
	wantEvents(t, ctx, db, "machine.resume", events...)
}

// A maximum-runtime suspension records the idle controller with reason
// max_runtime and the policy issuer in details.
func TestAuditMaxRuntimeSuspend(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e := s.SetIdlePolicy(ctx, p, execProject, c.MachineID, IdlePolicy{1, 0, 60}); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend")
	if _, e := db.ExecContext(ctx, `UPDATE machine_running_intervals SET accepted_at=clock_timestamp()-interval '90 seconds' WHERE machine_id=$1`, c.MachineID); e != nil {
		t.Fatal(e)
	}
	if e := s.ReconcileIdle(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1`, c.MachineID))
	if e != nil {
		t.Fatal(e)
	}
	wantEvents(t, ctx, db, "machine.suspend", registrationEvent{ActorKind: "system", ActorID: IdleController, Authn: "none", Outcome: "accepted", Reason: "max_runtime", Project: execProject, TargetID: c.MachineID, Operation: r.Discovery.Source.SuspendOperationID, Details: map[string]string{"checkpoint_id": r.ID, "issuer_id": p.User.ID}})
}
