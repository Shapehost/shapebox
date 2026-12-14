package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The control-plane abort of a suspend that failed after its durable intent
// (CKP-105 follow-up, slice S4 of docs/design/checkpoint-post-pause-recovery.md
// §4.1 and §4.3): a project writer admits it on an abortable (R0/R1)
// observation (S2); the node delivers the command to the helper (S3) under a
// grant of scope linux_checkpoint_suspend_abort; the helper's receipt fails
// the suspend operation with a tenant-visible reason, returns the machine to
// desired running and releases the checkpoint reservation, all in one
// transaction. A typed helper refusal holds the checkpoint instead
// (suspend_recovery_required), with every hold kept.
//
// The abort stays disabled unless the control plane enables it
// (checkpoint_suspend_abort): it relies on Firecracker serving one API
// request at a time (S0(a)), which has not been pinned on real Firecracker
// in a lab window yet.

// SuspendAbortCapability is the heartbeat capability of a node agent that
// delivers the suspend abort. The control plane admits an abort and hands
// it out only for such a node; an older agent would refuse the unknown state.
const SuspendAbortCapability = "checkpoint_suspend_abort"

// suspendAbortObservationLife is hostruntime.SuspendAbortObservationLife,
// the age past which an abortable observation no longer admits an abort;
// tests shorten it.
var suspendAbortObservationLife = hostruntime.SuspendAbortObservationLife

// SuspendAbortReason is the fixed reason on the failed suspend operation.
const SuspendAbortReason = "suspend_aborted"

// Typed refusals of the abort admission and authorization. Each keeps the
// conflict class: nothing was changed.
const (
	// SuspendAbortDisabled: the control plane does not enable the abort.
	SuspendAbortDisabled = "suspend_abort_disabled"
	// SuspendAbortNodeUnsupported: the node agent does not advertise
	// SuspendAbortCapability.
	SuspendAbortNodeUnsupported = "suspend_abort_node_unsupported"
	// SuspendAbortObservationExpired: the abortable observation is older
	// than hostruntime.SuspendAbortObservationLife; the node probes again.
	SuspendAbortObservationExpired = "suspend_abort_observation_expired"
)

// SuspendAbortRefusal names why an abort was not admitted or authorized.
type SuspendAbortRefusal struct{ Reason string }

func (e *SuspendAbortRefusal) Error() string {
	return fmt.Sprintf("checkpoint suspend abort refused: %s", e.Reason)
}

// Unwrap keeps the refusal in the conflict class.
func (e *SuspendAbortRefusal) Unwrap() error { return ErrConflict }

// Helper refusals the node reports (S3's typed 409 answers). Each is final
// for this abort: the checkpoint becomes suspend_recovery_required.
const (
	SuspendAbortRefusedStale     = "observation_stale"
	SuspendAbortRefusedTraced    = "publication_traced"
	SuspendAbortRefusedOwnerLost = "owner_lost"
)

func knownSuspendAbortRefusal(v string) bool {
	return v == SuspendAbortRefusedStale || v == SuspendAbortRefusedTraced || v == SuspendAbortRefusedOwnerLost
}

// SetCheckpointSuspendAbort enables or disables the suspend abort
// (checkpoint_suspend_abort in control-plane config). It is off by default.
// While off, no abort is admitted and no abort grant is signed; an admitted
// abort stays suspend_aborting, with every hold kept, until it is enabled
// again. A receipt or refusal the node already holds is still accepted.
func (s *Store) SetCheckpointSuspendAbort(enabled bool) { s.suspendAbortEnabled = enabled }

// CheckpointSuspendAbortSummary is the tenant-visible part of an abort: its
// operation, when it was admitted, how it ended and why. The command, the
// observation it binds and the helper's receipt (residue, runtime identity)
// are host detail kept in the record.
type CheckpointSuspendAbortSummary struct {
	OperationID string                        `json:"operation_id"`
	AdmittedAt  time.Time                     `json:"admitted_at"`
	Outcome     string                        `json:"outcome"`
	Refusal     string                        `json:"refusal,omitempty"`
	Reason      *CheckpointSuspendAbortReason `json:"reason,omitempty"`
}

// CheckpointSuspendAbortReason is the tenant-visible reason a suspend failed
// and was aborted back to running (Q2, design §4.1). It names the S1 stage
// and class of the failure, whether the guest was paused and for at most how
// long (its clock jumped, and its network sessions may have timed out), and
// the guest clock sync after the resume. It carries no host detail.
type CheckpointSuspendAbortReason struct {
	Reason       string `json:"reason"`
	CheckpointID string `json:"checkpoint_id"`
	Stage        string `json:"stage"`
	Class        string `json:"class"`
	GuestPaused  bool   `json:"guest_paused"`
	// PausedAtMostSeconds bounds the pause from above: from the suspend
	// command's issue to the resume (or the receipt, when an earlier
	// attempt resumed the guest). Zero when the guest was never paused.
	PausedAtMostSeconds int64  `json:"paused_at_most_seconds"`
	ClockSync           string `json:"clock_sync"`
}

func suspendAbortReason(r CheckpointOperation, receipt hostruntime.SuspendAbortResult) CheckpointSuspendAbortReason {
	out := CheckpointSuspendAbortReason{Reason: SuspendAbortReason, CheckpointID: r.ID, ClockSync: receipt.ClockSync}
	if r.SuspendFailure != nil {
		out.Stage, out.Class = r.SuspendFailure.Stage, r.SuspendFailure.Class
	}
	if receipt.Command.Observation.Class == hostruntime.SuspendResiduePausedUnpublished {
		out.GuestPaused = true
		end := receipt.CompletedAt
		if receipt.ResumeSentAt != nil {
			end = *receipt.ResumeSentAt
		}
		if d := end.Sub(receipt.Command.Suspend().IssuedAt); d > 0 {
			out.PausedAtMostSeconds = int64(math.Ceil(d.Seconds()))
		}
	}
	return out
}

func suspendAbortSummary(r CheckpointOperation) *CheckpointSuspendAbortSummary {
	c := r.SuspendAbortCommand
	if c == nil {
		return nil
	}
	out := &CheckpointSuspendAbortSummary{OperationID: c.OperationID, AdmittedAt: c.IssuedAt.UTC(), Outcome: "aborting"}
	switch {
	case r.SuspendAbortReceipt != nil:
		reason := suspendAbortReason(r, *r.SuspendAbortReceipt)
		out.Outcome, out.Reason = "aborted", &reason
	case r.SuspendAbortRefusal != "":
		out.Outcome, out.Refusal = "refused", r.SuspendAbortRefusal
	}
	return out
}

// TenantView is the checkpoint as a project member sees it: the suspend
// abort command and receipt are host detail and leave only their summary.
func (r CheckpointOperation) TenantView() CheckpointOperation {
	r.SuspendAbortCommand, r.SuspendAbortReceipt = nil, nil
	return r
}

// checkpointSuspendAbortCurrent is the historical authority of a suspend
// abort (design §3.2): the checkpoint is in state with the recorded failure
// and no suspend receipt; the machine is still the suspend's source, desired
// suspended and observed running or recovery_required; no stop row; the
// machine and checkpoint reservations are held; and the node is not revoked
// and reports the suspend's node generation (a reboot or a helper restart
// changes it and ends the abort's authority). It does not require fresh
// qualification, runtime_current or observed_at. The caller holds
// checkpointNode's locks or the admission's.
func checkpointSuspendAbortCurrent(ctx context.Context, tx *sql.Tx, r CheckpointOperation, state string) (Machine, error) {
	var empty Machine
	c := r.SuspendCommand
	if r.State != state || c == nil || !c.Valid() || c.CheckpointID != r.ID || r.SuspendReceipt != nil || r.SuspendFailure == nil {
		return empty, ErrConflict
	}
	s := c.Source
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3`, r.MachineID, r.ProjectID, r.NodeID))
	if e != nil {
		return empty, e
	}
	if s.MachineID != m.ID || s.ProjectID != m.ProjectID || s.NodeID != r.NodeID || m.CurrentOperationID != s.StartOperationID || m.AssignmentID != s.AssignmentID || m.AssignmentEpoch != s.AssignmentEpoch || m.Generation != s.Generation || m.DesiredState != "suspended" || (m.ObservedState != "running" && m.ObservedState != "recovery_required") {
		return empty, ErrConflict
	}
	var stop, held, checkpointHeld, current bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL),EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$3 AND released_at IS NULL),EXISTS(SELECT 1 FROM nodes WHERE id=$4 AND revoked_at IS NULL AND state<>'Revoked' AND reported_generation=$5)`, m.ID, s.StartOperationID, r.ID, r.NodeID, s.NodeGenerationSHA256).Scan(&stop, &held, &checkpointHeld, &current); e != nil {
		return empty, e
	}
	if stop || !held || !checkpointHeld || !current {
		return empty, ErrConflict
	}
	return m, nil
}

// suspendAbortCapable reports whether node advertises SuspendAbortCapability.
func suspendAbortCapable(ctx context.Context, tx *sql.Tx, node string) (bool, error) {
	var capable bool
	e := tx.QueryRowContext(ctx, `SELECT COALESCE(capabilities->$2 = '1'::jsonb,false) FROM nodes WHERE id=$1`, node, SuspendAbortCapability).Scan(&capable)
	return capable, e
}

// AbortCheckpointSuspend admits the abort of the machine's suspend that
// failed after its durable intent, back to running (Q1: a project writer). It
// requires the abort to be enabled, a recorded abortable observation younger
// than hostruntime.SuspendAbortObservationLife, the historical authority of
// checkpointSuspendAbortCurrent and a node that advertises
// SuspendAbortCapability. It writes the operation machine.checkpoint.suspend_abort,
// the abort command (which embeds the observation) and the audit event
// checkpoint.suspend.abort, and moves the checkpoint to suspend_aborting. The
// same key and body replays; the same key with another machine conflicts.
func (s *Store) AbortCheckpointSuspend(ctx context.Context, actor, project, machine, key string) (_ CheckpointOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-suspend-abort:"+project+":"+key); e != nil {
		return zero, false, e
	}
	var op string
	var old []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.suspend_abort' AND idempotency_key=$2`, project, key).Scan(&op, &old)
	if e == nil {
		if !bytes.Equal(old, hash[:]) {
			return zero, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE suspend_abort_operation_id=$1`, op))
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	if !s.suspendAbortEnabled {
		return zero, false, &SuspendAbortRefusal{Reason: SuspendAbortDisabled}
	}
	var node, pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return zero, false, ErrUnauthorized
	}
	// CKP-104: refused on a revoked node, read under the node row lock that
	// the revoke takes.
	if e = lockAdmissionNode(ctx, tx, node); e != nil {
		return zero, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); e != nil {
		return zero, false, e
	}
	if e = rebootUnfenced(ctx, tx, machine); e != nil {
		return zero, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspending' FOR UPDATE`, machine))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if e != nil {
		return zero, false, e
	}
	if _, e = checkpointSuspendAbortCurrent(ctx, tx, r, "suspending"); e != nil {
		return zero, false, e
	}
	capable, e := suspendAbortCapable(ctx, tx, r.NodeID)
	if e != nil {
		return zero, false, e
	}
	if !capable {
		return zero, false, &SuspendAbortRefusal{Reason: SuspendAbortNodeUnsupported}
	}
	rec, e := readSuspendRecovery(ctx, tx, r.ID)
	if e != nil {
		return zero, false, e
	}
	o := rec.observation
	if o == nil || !hostruntime.SuspendResidueAbortable(o.Class) || o.Runtime == nil || !sameCheckpointJSON(o.Probe.Suspend, r.SuspendCommand) {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	issued := now
	if issued.Before(o.ObservedAt) {
		// The helper's clock may run a little ahead of ours (the observation
		// was accepted up to 5 s in the future).
		issued = o.ObservedAt.UTC()
	}
	if issued.Sub(o.ObservedAt) > suspendAbortObservationLife {
		return zero, false, &SuspendAbortRefusal{Reason: SuspendAbortObservationExpired}
	}
	op, e = id()
	if e != nil {
		return zero, false, e
	}
	command := hostruntime.SuspendAbortCommand{Version: 1, OperationID: op, Observation: *o, IssuedAt: issued}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.suspend_abort',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return zero, false, e
	}
	body, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_aborting',suspend_abort_operation_id=$2,suspend_abort_command=$3 WHERE id=$1 AND state='suspending'`, r.ID, op, string(body)); e != nil {
		return zero, false, e
	}
	requested, _ := json.Marshal(map[string]string{"machine_id": machine, "checkpoint_id": r.ID, "suspend_operation_id": r.SuspendCommand.Source.SuspendOperationID})
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, requested); e != nil {
		return zero, false, e
	}
	r.State = "suspend_aborting"
	r.SuspendAbortCommand = &command
	r.SuspendAbort = suspendAbortSummary(r)
	event := audit.User(actor, "checkpoint.suspend.abort", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("checkpoint_id", r.ID)
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, event))
}

// AuthorizeCheckpointSuspendAbort signs the abort grant for the node's own
// suspend_aborting checkpoint whose command digest is hash: scope
// linux_checkpoint_suspend_abort, the node, the suspend's node generation and
// the abort operation, at most 30 s. It re-checks the historical authority,
// the capability and that the abort is enabled.
func (s *Store) AuthorizeCheckpointSuspendAbort(ctx context.Context, leaf *x509.Certificate, checkpointID, hash string) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	if !commandID.MatchString(checkpointID) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return zero, e
	}
	c := r.SuspendAbortCommand
	if r.State != "suspend_aborting" || c == nil || c.SHA256() != hash || c.Suspend().CheckpointID != r.ID {
		return zero, ErrConflict
	}
	if !s.suspendAbortEnabled {
		return zero, &SuspendAbortRefusal{Reason: SuspendAbortDisabled}
	}
	if _, e = checkpointSuspendAbortCurrent(ctx, tx, r, "suspend_aborting"); e != nil {
		return zero, e
	}
	capable, e := suspendAbortCapable(ctx, tx, r.NodeID)
	if e != nil {
		return zero, e
	}
	if !capable {
		return zero, &SuspendAbortRefusal{Reason: SuspendAbortNodeUnsupported}
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, e
	}
	now = now.UTC()
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointSuspendAbortScope, hash, r.NodeID, c.Suspend().Source.NodeGenerationSHA256, c.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return zero, e
	}
	if e = tx.Commit(); e != nil {
		return zero, e
	}
	return g, nil
}

// checkpointSuspendAbortSettle is the machine check of a completion or a
// refusal: the machine is still the suspend's source, desired suspended, with
// no stop row and both reservations held. It does not require the node's
// current generation: the receipt or refusal is a durable host fact, and a
// reboot after it must not strand the checkpoint.
func checkpointSuspendAbortSettle(ctx context.Context, tx *sql.Tx, r CheckpointOperation) (Machine, error) {
	var empty Machine
	c := r.SuspendCommand
	if r.State != "suspend_aborting" || c == nil || r.SuspendReceipt != nil || r.SuspendAbortCommand == nil {
		return empty, ErrConflict
	}
	s := c.Source
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3`, r.MachineID, r.ProjectID, r.NodeID))
	if e != nil {
		return empty, e
	}
	if m.CurrentOperationID != s.StartOperationID || m.AssignmentID != s.AssignmentID || m.AssignmentEpoch != s.AssignmentEpoch || m.Generation != s.Generation || m.DesiredState != "suspended" || m.ObservedRevision == math.MaxInt64 {
		return empty, ErrConflict
	}
	var stop, held, checkpointHeld bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NULL),EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$3 AND released_at IS NULL)`, m.ID, s.StartOperationID, r.ID).Scan(&stop, &held, &checkpointHeld); e != nil {
		return empty, e
	}
	if stop || !held || !checkpointHeld {
		return empty, ErrConflict
	}
	return m, nil
}

// CompleteCheckpointSuspendAbort accepts the helper's abort receipt, once. An
// identical receipt is a replay; any other is a conflict. In one transaction
// it moves the checkpoint to suspend_aborted, releases the checkpoint
// reservation (proof kind checkpoint_suspend_abort), fails the suspend
// operation with the tenant-visible reason, succeeds the abort operation,
// and returns the machine to desired and observed running with a fresh
// observation. The machine reservation stays: the machine runs. The tenant
// re-issues a suspend if they still want one (Q5).
func (s *Store) CompleteCheckpointSuspendAbort(ctx context.Context, leaf *x509.Certificate, input hostruntime.SuspendAbortResult) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Suspend().CheckpointID)
	if e != nil {
		return zero, false, e
	}
	if r.SuspendAbortCommand == nil || !input.ValidFor(*r.SuspendAbortCommand) {
		return zero, false, ErrConflict
	}
	if r.SuspendAbortReceipt != nil {
		if !sameCheckpointJSON(r.SuspendAbortReceipt, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	m, e := checkpointSuspendAbortSettle(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_aborted',suspend_abort_receipt=$2 WHERE id=$1 AND state='suspend_aborting'`, r.ID, string(raw)); e != nil {
		return zero, false, e
	}
	receiptHash := sha256.Sum256(raw)
	proof, _ := json.Marshal(map[string]any{"version": 1, "kind": "checkpoint_suspend_abort", "operation_id": input.Command.OperationID, "checkpoint_id": r.ID, "suspend_operation_id": r.SuspendCommand.Source.SuspendOperationID, "receipt_sha256": fmt.Sprintf("%x", receiptHash)})
	released, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID, string(proof))
	if e != nil {
		return zero, false, e
	}
	if n, e := released.RowsAffected(); e != nil || n != 1 {
		return zero, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='running',desired_revision=desired_revision+1,observed_state='running',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_idle_policies SET suspension_reason='',wake_checkpoint_id=NULL,wake_operation_id=NULL WHERE machine_id=$1`, m.ID); e != nil {
		return zero, false, e
	}
	r.State = "suspend_aborted"
	r.SuspendAbortReceipt = &input
	reason := suspendAbortReason(r, input)
	visible, _ := json.Marshal(reason)
	for _, transition := range []struct{ id, status string }{{r.SuspendCommand.Source.SuspendOperationID, "failed"}, {input.Command.OperationID, "succeeded"}} {
		var revision int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, transition.id, transition.status, string(visible)).Scan(&revision); e != nil {
			return zero, false, e
		}
		if e = observationEvent(ctx, tx, transition.id, "operation.transitioned", revision, visible); e != nil {
			return zero, false, e
		}
	}
	if e = observationEvent(ctx, tx, m.CurrentOperationID, "machine.runtime_observed", m.ObservedRevision+1, visible); e != nil {
		return zero, false, e
	}
	r.SuspendAbort = suspendAbortSummary(r)
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, r.NodeID, "checkpoint.suspend.abort", r.ProjectID, r.MachineID, input.Command.OperationID, receiptHash[:])))
}

// SuspendAbortRefusalReport is the node's report that the helper refused its
// abort with a typed answer that no later attempt of the same command can
// change (S3: observation stale, publication traced, owner lost).
type SuspendAbortRefusalReport struct {
	Version       int    `json:"version"`
	CheckpointID  string `json:"checkpoint_id"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	Refusal       string `json:"refusal"`
}

func (r SuspendAbortRefusalReport) Valid() bool {
	return r.Version == 1 && commandID.MatchString(r.CheckpointID) && commandID.MatchString(r.OperationID) && commandHash.MatchString(r.CommandSHA256) && knownSuspendAbortRefusal(r.Refusal)
}

// RefuseCheckpointSuspendAbort records the node's typed refusal of its own
// suspend_aborting checkpoint, once: the checkpoint becomes the held
// suspend_recovery_required and the machine observed recovery_required, the
// abort operation fails with the refusal class, and every hold, reservation
// and the suspend operation stay as they are. The checkpoint keeps the
// abortable observation it was admitted on, so neither a new probe nor the R4
// disposal (S5b, which admits an owner_lost observation only) takes it: it
// has no product exit yet (design §10.6). An identical report is a replay; a
// different one conflicts.
func (s *Store) RefuseCheckpointSuspendAbort(ctx context.Context, leaf *x509.Certificate, input SuspendAbortRefusalReport) (CheckpointOperation, bool, error) {
	var zero CheckpointOperation
	if !input.Valid() {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	c := r.SuspendAbortCommand
	if c == nil || c.OperationID != input.OperationID || c.SHA256() != input.CommandSHA256 {
		return zero, false, ErrConflict
	}
	if r.SuspendAbortRefusal != "" {
		if r.SuspendAbortRefusal != input.Refusal {
			return zero, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	m, e := checkpointSuspendAbortSettle(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_recovery_required',suspend_abort_refusal=$2,suspend_abort_refused_at=$3 WHERE id=$1 AND state='suspend_aborting'`, r.ID, input.Refusal, now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='recovery_required',observed_at=$2,observed_revision=observed_revision+1 WHERE id=$1`, m.ID, now); e != nil {
		return zero, false, e
	}
	visible, _ := json.Marshal(map[string]string{"checkpoint_id": r.ID, "refusal": input.Refusal})
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, c.OperationID, string(visible)).Scan(&revision); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, c.OperationID, "operation.transitioned", revision, visible); e != nil {
		return zero, false, e
	}
	if e = observationEvent(ctx, tx, m.CurrentOperationID, "machine.runtime_observed", m.ObservedRevision+1, visible); e != nil {
		return zero, false, e
	}
	r.State = "suspend_recovery_required"
	r.SuspendAbortRefusal = input.Refusal
	r.SuspendAbort = suspendAbortSummary(r)
	return confirmedRelease(r, false, tx.Commit())
}
