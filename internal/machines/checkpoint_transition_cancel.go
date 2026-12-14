package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Cancellation of an admitted, never-authorized transition (gap G18 of
// docs/runbooks/m5-lab02-installed-transition.md; docs/checkpoint-transition-
// execution.md "Cancelling an admission that was never launched").
//
// After admission (I.4) the checkpoint is `transitioning` and the only other
// exit is checkpoint-transition-terminal, which the node can complete only
// for a launch it journaled. An admission whose launch (I.5) never obtained
// execution authority has nothing on the node to settle: the helper writes
// nothing durable before it holds a launch grant, and every grant is signed
// only with its row in checkpoint_transition_execution_grants (design F5/F6).
// The proof is therefore made by the control plane alone, from its own rows,
// under the lock that serializes grant issuance: the node row (§4.5 step 1,
// pinned by #459). No host or node assertion is an input.
//
// The cancellation returns the machine, its reservation and the checkpoint to
// the exact values admission replaced (recorded at admission in
// checkpoint_transition_attempts.admitted_from), releases the attempt's
// target-copy debt with a typed copy release, closes the attempt's operation
// as `canceled` and records the cancellation. Migration 0068 re-asserts the
// proof in the database and refuses every later grant, receipt, lifecycle row
// or launch preparation for the attempt.

// TransitionCancelAcknowledgement is the explicit, typed decision that an
// admitted transition is closed without ever running (design Q11 (b)).
const TransitionCancelAcknowledgement = "closed_unrun"

// TransitionCancelOutcome is the typed outcome recorded on the attempt's
// operation and in the cancellation record.
const TransitionCancelOutcome = "canceled_never_authorized"

// Typed refusal reasons. Each unwraps to ErrConflict except the
// acknowledgement reason, which unwraps to ErrInvalid.
const (
	TransitionCancelAcknowledgementRequired = "transition_cancel_acknowledgement_required"
	TransitionCancelNotAdmitted             = "transition_not_admitted"
	TransitionCancelSelectionChanged        = "transition_selection_changed"
	TransitionCancelAdmissionUnrecorded     = "transition_admission_unrecorded"
	TransitionCancelAdmissionChanged        = "transition_admission_changed"
	TransitionCancelLaunchAuthorized        = "transition_launch_authorized"
	TransitionCancelCommandReceived         = "transition_command_received"
	TransitionCancelLifecycleStarted        = "transition_lifecycle_started"
	TransitionCancelRebootFenced            = "transition_reboot_fenced"
	// TransitionCanceled is returned to the node by the transition launch
	// endpoints for an exact canceled command: nothing may be prepared,
	// authorized or looked up for it again.
	TransitionCanceled = "transition_canceled"
)

// TransitionRefusal is a typed transition refusal. It unwraps to the class the
// same request was refused with before the reason existed, so the HTTP status
// is unchanged and only the reason is added.
type TransitionRefusal struct {
	Reason string
}

func (e *TransitionRefusal) Error() string { return fmt.Sprintf("transition refused: %s", e.Reason) }

// Unwrap: the missing acknowledgement is invalid input; every other reason
// is a conflict with current state.
func (e *TransitionRefusal) Unwrap() error {
	if e.Reason == TransitionCancelAcknowledgementRequired {
		return ErrInvalid
	}
	return ErrConflict
}

func transitionRefusal(reason string) error { return &TransitionRefusal{Reason: reason} }

// TransitionCancelRequest names exactly what is canceled: the admitted
// command of one checkpoint, and the explicit acknowledgement.
type TransitionCancelRequest struct {
	CheckpointID           string `json:"checkpoint_id"`
	CommandSHA256          string `json:"command_sha256"`
	AcknowledgeClosedUnrun bool   `json:"acknowledge_closed_unrun"`
}

// TransitionCancelOperation is the stored, immutable cancellation record.
type TransitionCancelOperation struct {
	Version             int       `json:"version"`
	OperationID         string    `json:"operation_id"`
	Outcome             string    `json:"outcome"`
	Acknowledgement     string    `json:"acknowledgement"`
	CheckpointID        string    `json:"checkpoint_id"`
	MachineID           string    `json:"machine_id"`
	NodeID              string    `json:"node_id"`
	ResumeOperationID   string    `json:"resume_operation_id"`
	CommandSHA256       string    `json:"command_sha256"`
	TransitionID        string    `json:"transition_id"`
	RestoredOperationID string    `json:"restored_operation_id"`
	RestoredState       string    `json:"restored_state"`
	ReleasedCopyDiskMiB int64     `json:"released_copy_disk_mib"`
	PreparationIssued   bool      `json:"preparation_issued"`
	CanceledAt          time.Time `json:"canceled_at"`
}

// transitionAdmittedFrom is the exact pre-admission state, recorded by
// admission before it changes anything. Every column admission writes on the
// machine, its open reservation and the checkpoint is listed; nothing else.
type transitionAdmittedFrom struct {
	Version int `json:"version"`
	Machine struct {
		CurrentOperationID   string     `json:"current_operation_id"`
		AssignmentID         string     `json:"assignment_id"`
		Generation           int64      `json:"generation"`
		NodeGenerationSHA256 string     `json:"node_generation_sha256"`
		DesiredState         string     `json:"desired_state"`
		ObservedState        string     `json:"observed_state"`
		ObservedAt           *time.Time `json:"observed_at"`
		RuntimeStartedAt     *time.Time `json:"runtime_started_at"`
		RuntimeStoppedAt     *time.Time `json:"runtime_stopped_at"`
	} `json:"machine"`
	Reservation struct {
		ComputeReleasedAt *time.Time `json:"compute_released_at"`
	} `json:"reservation"`
	Checkpoint struct {
		State              string          `json:"state"`
		ResumeOperationID  string          `json:"resume_operation_id"`
		ResumeCommand      json.RawMessage `json:"resume_command"`
		ResumeIssuerID     string          `json:"resume_issuer_id"`
		ResumeReceipt      json.RawMessage `json:"resume_receipt"`
		RefusalProbe       json.RawMessage `json:"refusal_probe"`
		RefusalObservation json.RawMessage `json:"refusal_observation"`
	} `json:"checkpoint"`
}

// transitionAdmittedFromQuery reads the pre-admission values ($1 machine, $2
// checkpoint). Admission runs it under its machine and checkpoint locks,
// before its first write.
const transitionAdmittedFromQuery = `SELECT jsonb_build_object('version',1,
 'machine',(SELECT jsonb_build_object('current_operation_id',current_operation_id,'assignment_id',assignment_id,'generation',generation,'node_generation_sha256',node_generation_sha256,'desired_state',desired_state,'observed_state',observed_state,'observed_at',observed_at,'runtime_started_at',runtime_started_at,'runtime_stopped_at',runtime_stopped_at) FROM machines WHERE id=$1),
 'reservation',(SELECT jsonb_build_object('compute_released_at',compute_released_at) FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL),
 'checkpoint',(SELECT jsonb_build_object('state',state,'resume_operation_id',resume_operation_id,'resume_command',resume_command,'resume_issuer_id',resume_issuer_id,'resume_receipt',resume_receipt,'refusal_probe',refusal_probe,'refusal_observation',refusal_observation) FROM machine_checkpoints WHERE id=$2))`

// cancelCheckpointTransition is the G18 settlement. Lock order: the node row
// first (the lock every grant path takes before it reads the fence or signs),
// then the machine, the checkpoint and the attempt rows. Every proof query is
// its own statement after the node lock, so under READ COMMITTED it sees any
// grant transaction that held the node lock before it (design §4.5 step 1).
func (s *Store) cancelCheckpointTransition(ctx context.Context, actor, project, machine, key string, in TransitionCancelRequest) (TransitionCancelOperation, bool, error) {
	var zero TransitionCancelOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) || !commandID.MatchString(in.CheckpointID) || !commandHash.MatchString(in.CommandSHA256) {
		return zero, false, ErrInvalid
	}
	if !in.AcknowledgeClosedUnrun {
		return zero, false, transitionRefusal(TransitionCancelAcknowledgementRequired)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, false, err
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(struct {
		Machine string                  `json:"machine_id"`
		Request TransitionCancelRequest `json:"request"`
	}{machine, in})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "transition-cancel:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint-transition-cancel' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := readTransitionCancel(ctx, tx, old)
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(out, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	var node string
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, false, ErrUnauthorized
	}
	// The serializing lock (design §4.5 step 1). Nothing that decides the
	// outcome is read before it, and nothing below is a subquery of it.
	if err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return zero, false, err
	}
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		if errors.Is(err, ErrConflict) {
			return zero, false, transitionRefusal(TransitionCancelRebootFenced)
		}
		return zero, false, err
	}
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND project_id=$3 FOR UPDATE`, in.CheckpointID, machine, project))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, ErrUnauthorized
	}
	if err != nil {
		return zero, false, err
	}
	if cp.State != "transitioning" || cp.ResumeCommand == nil || cp.ResumeCommand.Version != 7 || !cp.ResumeCommand.Valid() {
		return zero, false, transitionRefusal(TransitionCancelNotAdmitted)
	}
	c := *cp.ResumeCommand
	if c.SHA256() != in.CommandSHA256 {
		return zero, false, transitionRefusal(TransitionCancelSelectionChanged)
	}
	op := c.OperationID
	var transitionID string
	var preparation, admittedRaw []byte
	if err = tx.QueryRowContext(ctx, `SELECT transition_id,preparation_request,admitted_from FROM checkpoint_transition_attempts WHERE operation_id=$1 FOR UPDATE`, op).Scan(&transitionID, &preparation, &admittedRaw); err != nil {
		return zero, false, err
	}
	r, err := readTransitionOperation(ctx, tx, op)
	if err != nil {
		return zero, false, err
	}
	if r.Result != nil || r.CheckpointID != cp.ID || r.Command.SHA256() != c.SHA256() {
		return zero, false, transitionRefusal(TransitionCancelNotAdmitted)
	}
	// Proof, one statement each (never folded into a locking statement).
	var grants int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1 OR operation_id IN (SELECT operation_id FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1)`, op).Scan(&grants); err != nil {
		return zero, false, err
	}
	if grants != 0 {
		return zero, false, transitionRefusal(TransitionCancelLaunchAuthorized)
	}
	var received bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1)`, op).Scan(&received); err != nil {
		return zero, false, err
	}
	if received {
		return zero, false, transitionRefusal(TransitionCancelCommandReceived)
	}
	var lifecycle bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1) OR EXISTS(SELECT 1 FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1)`, op).Scan(&lifecycle); err != nil {
		return zero, false, err
	}
	if lifecycle {
		return zero, false, transitionRefusal(TransitionCancelLifecycleStarted)
	}
	// The admission must still be exactly what admission wrote.
	if len(admittedRaw) == 0 {
		return zero, false, transitionRefusal(TransitionCancelAdmissionUnrecorded)
	}
	var from transitionAdmittedFrom
	if json.Unmarshal(admittedRaw, &from) != nil || !from.valid(c) {
		return zero, false, transitionRefusal(TransitionCancelAdmissionChanged)
	}
	var unchanged bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machines m JOIN machine_reservations h ON h.machine_id=m.id JOIN operations o ON o.id=m.current_operation_id WHERE m.id=$1 AND m.node_id=$2 AND m.current_operation_id=$3 AND m.assignment_id=$4 AND m.generation=$5 AND m.node_generation_sha256=$6 AND m.desired_state='running' AND m.observed_state='resuming' AND m.observed_at IS NULL AND m.runtime_started_at IS NULL AND m.runtime_stopped_at IS NULL AND h.released_at IS NULL AND h.compute_released_at IS NULL AND h.disk_released_at IS NULL AND o.status='pending' AND o.action='machine.checkpoint-transition') AND EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=$7 AND resume_operation_id=$3 AND resume_receipt IS NULL AND refusal_probe IS NULL AND refusal_observation IS NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$3) AND EXISTS(SELECT 1 FROM machine_incarnations WHERE operation_id=$3 AND machine_id=$1 AND transition_canceled_at IS NULL)`, machine, c.NodeID, op, c.AssignmentID, c.Generation, c.NodeGeneration, cp.ID).Scan(&unchanged); err != nil {
		return zero, false, err
	}
	if !unchanged {
		return zero, false, transitionRefusal(TransitionCancelAdmissionChanged)
	}
	var additional int64
	if err = tx.QueryRowContext(ctx, `SELECT additional_disk_mib FROM checkpoint_resume_attempts WHERE operation_id=$1 AND checkpoint_id=$2 AND machine_id=$3 AND node_id=$4`, op, cp.ID, machine, c.NodeID).Scan(&additional); err != nil {
		return zero, false, err
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	out := TransitionCancelOperation{Version: 1, OperationID: operation, Outcome: TransitionCancelOutcome, Acknowledgement: TransitionCancelAcknowledgement, CheckpointID: cp.ID, MachineID: machine, NodeID: c.NodeID, ResumeOperationID: op, CommandSHA256: c.SHA256(), TransitionID: transitionID, RestoredOperationID: from.Machine.CurrentOperationID, RestoredState: from.Checkpoint.State, ReleasedCopyDiskMiB: additional, PreparationIssued: len(preparation) > 0, CanceledAt: now.UTC()}
	record, _ := json.Marshal(out)
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition-cancel',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, raw); err != nil {
		return zero, false, err
	}
	// Restore the exact pre-admission values. Revision counters advance.
	if _, err = tx.ExecContext(ctx, `UPDATE machines m SET current_operation_id=x.s->>'current_operation_id',assignment_id=x.s->>'assignment_id',generation=(x.s->>'generation')::bigint,node_generation_sha256=x.s->>'node_generation_sha256',desired_state=x.s->>'desired_state',observed_state=x.s->>'observed_state',observed_at=(x.s->>'observed_at')::timestamptz,runtime_started_at=(x.s->>'runtime_started_at')::timestamptz,runtime_stopped_at=(x.s->>'runtime_stopped_at')::timestamptz,desired_revision=m.desired_revision+1,observed_revision=m.observed_revision+1 FROM (SELECT admitted_from->'machine' s FROM checkpoint_transition_attempts WHERE operation_id=$2) x WHERE m.id=$1`, machine, op); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_reservations h SET compute_released_at=(x.s->>'compute_released_at')::timestamptz FROM (SELECT admitted_from->'reservation' s FROM checkpoint_transition_attempts WHERE operation_id=$2) x WHERE h.machine_id=$1 AND h.released_at IS NULL`, machine, op); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_checkpoints c SET state=x.s->>'state',resume_operation_id=x.s->>'resume_operation_id',resume_command=NULLIF(x.s->'resume_command','null'::jsonb),resume_issuer_id=x.s->>'resume_issuer_id',resume_receipt=NULLIF(x.s->'resume_receipt','null'::jsonb),refusal_probe=NULLIF(x.s->'refusal_probe','null'::jsonb),refusal_observation=NULLIF(x.s->'refusal_observation','null'::jsonb) FROM (SELECT admitted_from->'checkpoint' s FROM checkpoint_transition_attempts WHERE operation_id=$2) x WHERE c.id=$1`, cp.ID, op); err != nil {
		return zero, false, err
	}
	if additional > 0 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_resume_copy_releases(resume_operation_id,checkpoint_id,release_operation_id,copy_disk_mib,receipt,completed_at) VALUES($1,$2,$3,$4,$5,$6)`, op, cp.ID, operation, additional, string(record), now); err != nil {
			return zero, false, err
		}
	}
	// The 0068 insert trigger re-proves absence of authority in the database.
	if _, err = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_cancellations(operation_id,resume_operation_id,checkpoint_id,issuer_id,command_sha256,acknowledgement,record,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, operation, op, cp.ID, actor, c.SHA256(), TransitionCancelAcknowledgement, string(record), now); err != nil {
		return zero, false, err
	}
	// The never-delivered incarnation stays as history; its generation may be
	// admitted again because the checkpoint's ownership fixes the next
	// transition's generation (checkpoint.TransitionResumeIdentity).
	if _, err = tx.ExecContext(ctx, `UPDATE machine_incarnations SET transition_canceled_at=$2 WHERE operation_id=$1 AND transition_canceled_at IS NULL`, op, now); err != nil {
		return zero, false, err
	}
	for _, v := range []struct{ id, status string }{{op, "canceled"}, {operation, "succeeded"}} {
		var revision int64
		if err = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 RETURNING revision`, v.id, v.status, string(record)).Scan(&revision); err != nil {
			return zero, false, err
		}
		if err = observationEvent(ctx, tx, v.id, "operation.transitioned", revision, record); err != nil {
			return zero, false, err
		}
	}
	return confirmedRelease(out, false, audit.RecordAndCommit(ctx, tx, operatorEvent(actor, true, "checkpoint.transition", "machine.checkpoint-transition-cancel", project, machine, operation)))
}

// valid checks the recorded pre-admission state against the admission's own
// preconditions and the admitted command it was recorded for.
func (f transitionAdmittedFrom) valid(c Command) bool {
	m, k := f.Machine, f.Checkpoint
	return f.Version == 1 && m.CurrentOperationID == c.PreviousOperationID && m.CurrentOperationID != c.OperationID && m.AssignmentID != "" && m.AssignmentID != c.AssignmentID && m.Generation+1 == c.Generation && commandHash.MatchString(m.NodeGenerationSHA256) && m.DesiredState == "suspended" && m.ObservedState == "suspended" && f.Reservation.ComputeReleasedAt != nil && k.State == "resume_retryable" && k.ResumeOperationID == c.PreviousOperationID && len(k.ResumeCommand) > 0 && string(k.ResumeCommand) != "null" && k.ResumeIssuerID != ""
}

func readTransitionCancel(ctx context.Context, tx *sql.Tx, operation string) (TransitionCancelOperation, error) {
	var out TransitionCancelOperation
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT record FROM checkpoint_transition_cancellations WHERE operation_id=$1`, operation).Scan(&raw); err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out) != nil || out.Version != 1 || out.OperationID != operation {
		return TransitionCancelOperation{}, ErrConflict
	}
	return out, nil
}

// transitionCanceledRefusal is the typed answer of the node launch endpoints
// for an exact canceled command of this checkpoint. The caller has already
// authenticated the node and locked the checkpoint (checkpointNode).
func transitionCanceledRefusal(ctx context.Context, tx *sql.Tx, checkpointID, hash string) error {
	var canceled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_cancellations WHERE checkpoint_id=$1 AND command_sha256=$2)`, checkpointID, hash).Scan(&canceled); err != nil {
		return err
	}
	if canceled {
		return transitionRefusal(TransitionCanceled)
	}
	return nil
}
