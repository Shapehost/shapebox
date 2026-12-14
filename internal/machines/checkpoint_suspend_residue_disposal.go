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

// The R4 residue disposal (CKP-105 follow-up, slice S5b of
// docs/design/checkpoint-post-pause-recovery.md §3.4, §5 and §8 Q6). A suspend
// that failed after its durable intent, whose recorded observation is
// owner_lost (R4: the paused guest's RAM is gone and nothing was published),
// keeps its RAM copies at rest on the host. The platform operator alone may
// admit their disposal; the helper removes them by identity and writes the
// failed receipt. The checkpoint then becomes suspend_disposed and the machine
// (observed recovery_required) keeps every hold until it is deleted: owner
// decision Q6 lets it leave service by delete only, and the delete's
// completion releases the checkpoint reservation.

// SuspendResidueDisposalCapability is the heartbeat capability a node
// advertises when its agent delivers the R4 residue disposal. The control
// plane admits a disposal only for such a node.
const SuspendResidueDisposalCapability = "checkpoint_suspend_residue_disposal"

// ErrPlatformOperatorRequired is the typed refusal of a project writer who
// asks for an action that only the platform operator may admit (owner
// decision Q6 for the R4 residue disposal). It is an ErrUnauthorized.
var ErrPlatformOperatorRequired = fmt.Errorf("%w: platform operator required", ErrUnauthorized)

// suspendResidueDisposalAction is the operations action of the admission.
const suspendResidueDisposalAction = "machine.checkpoint.suspend-residue-dispose"

// SuspendResidueDisposalOperation is one admitted disposal and, once the node
// delivered it, the helper's receipt.
type SuspendResidueDisposalOperation struct {
	OperationID  string                                    `json:"operation_id"`
	CheckpointID string                                    `json:"checkpoint_id"`
	MachineID    string                                    `json:"machine_id"`
	ProjectID    string                                    `json:"project_id"`
	NodeID       string                                    `json:"node_id"`
	IssuerID     string                                    `json:"issuer_id"`
	Command      hostruntime.SuspendResidueDisposalCommand `json:"command"`
	Receipt      *hostruntime.SuspendResidueDisposalResult `json:"receipt,omitempty"`
	AdmittedAt   time.Time                                 `json:"admitted_at"`
	CompletedAt  *time.Time                                `json:"completed_at,omitempty"`
}

const suspendDisposalColumns = "operation_id,checkpoint_id,machine_id,project_id,node_id,issuer_id,command_sha256,command,receipt,receipt_sha256,admitted_at,completed_at"

func scanSuspendDisposal(row scanner) (SuspendResidueDisposalOperation, error) {
	var out SuspendResidueDisposalOperation
	var commandSHA string
	var command, receipt []byte
	var receiptSHA sql.NullString
	var completed sql.NullTime
	if e := row.Scan(&out.OperationID, &out.CheckpointID, &out.MachineID, &out.ProjectID, &out.NodeID, &out.IssuerID, &commandSHA, &command, &receipt, &receiptSHA, &out.AdmittedAt, &completed); e != nil {
		return out, e
	}
	out.AdmittedAt = out.AdmittedAt.UTC()
	if json.Unmarshal(command, &out.Command) != nil || !out.Command.Valid() || out.Command.SHA256() != commandSHA || out.Command.OperationID != out.OperationID || out.Command.Suspend().CheckpointID != out.CheckpointID {
		return out, ErrConflict
	}
	if len(receipt) > 0 {
		var r hostruntime.SuspendResidueDisposalResult
		if json.Unmarshal(receipt, &r) != nil || !r.ValidFor(out.Command) || !receiptSHA.Valid || r.SHA256() != receiptSHA.String || !completed.Valid {
			return out, ErrConflict
		}
		at := completed.Time.UTC()
		out.Receipt, out.CompletedAt = &r, &at
	}
	return out, nil
}

// suspendDisposalHeld reads the checkpoint's held owner_lost observation and
// checks the historical authority of its disposal (design §3.2, as the probe's
// checkpointSuspendRecoveryCurrent): the checkpoint is held or disposed
// (states), the suspend has no receipt, the observation is the R4 class of
// this suspend, and the machine is still the suspend's source, observed
// recovery_required with desired suspended, with no stop row and both the
// machine and the checkpoint reservation held. It does not require fresh
// qualification, runtime_current or the node's reported generation: R4 is
// exactly the owner a helper restart or a reboot lost.
func suspendDisposalHeld(ctx context.Context, tx *sql.Tx, r CheckpointOperation, states ...string) (Machine, hostruntime.SuspendRecoveryObservation, error) {
	var m Machine
	var o hostruntime.SuspendRecoveryObservation
	stateOK := false
	for _, s := range states {
		stateOK = stateOK || r.State == s
	}
	c := r.SuspendCommand
	if !stateOK || c == nil || !c.Valid() || c.CheckpointID != r.ID || r.SuspendReceipt != nil || r.SuspendFailure == nil {
		return m, o, ErrConflict
	}
	rec, e := readSuspendRecovery(ctx, tx, r.ID)
	if e != nil {
		return m, o, e
	}
	if rec.observation == nil || rec.observation.Class != hostruntime.SuspendResidueOwnerLost || !sameCheckpointJSON(rec.observation.Probe.Suspend, c) {
		return m, o, ErrConflict
	}
	o = *rec.observation
	s := c.Source
	m, e = scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3`, r.MachineID, r.ProjectID, r.NodeID))
	if e != nil {
		return m, o, e
	}
	if s.MachineID != m.ID || s.ProjectID != m.ProjectID || s.NodeID != r.NodeID || m.CurrentOperationID != s.StartOperationID || m.AssignmentID != s.AssignmentID || m.AssignmentEpoch != s.AssignmentEpoch || m.Generation != s.Generation || m.DesiredState != "suspended" || m.ObservedState != "recovery_required" {
		return m, o, ErrConflict
	}
	var stop, held, checkpointHeld bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE machine_id=$1 AND create_operation_id=$2),EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL),EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$3 AND released_at IS NULL)`, m.ID, s.StartOperationID, r.ID).Scan(&stop, &held, &checkpointHeld); e != nil {
		return m, o, e
	}
	if stop || !held || !checkpointHeld {
		return m, o, ErrConflict
	}
	return m, o, nil
}

// DisposeCheckpointSuspendResidue admits the R4 residue disposal of the
// machine's held checkpoint. Only a platform operator may admit it (owner
// decision Q6), acting in the project with write membership as every
// checkpoint operator family; a project writer who is not a platform operator
// gets ErrPlatformOperatorRequired, anyone else ErrUnauthorized. The admission is idempotent by key. It releases nothing:
// the node delivers the command, and the machine leaves service by delete
// only. The admission records the SEC-07 event checkpoint.dispose with this
// family.
func (s *Store) DisposeCheckpointSuspendResidue(ctx context.Context, actor, project, machine, key string) (_ SuspendResidueDisposalOperation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero SuspendResidueDisposalOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return zero, false, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer func() { err = rollbackAdmission(tx, err) }()
	// The platform operator acting in the project, as every checkpoint
	// operator family (admin and write membership); a project writer who is
	// not a platform operator gets the typed refusal.
	if err = admin(ctx, tx, actor); err != nil {
		return zero, false, operatorRefusal(ctx, tx, err, actor, project, machine)
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, false, err
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "suspend-residue-dispose:"+project+":"+key); err != nil {
		return zero, false, err
	}
	var old string
	var oldHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.suspend-residue-dispose' AND idempotency_key=$2`, project, key).Scan(&old, &oldHash)
	if err == nil {
		if !bytes.Equal(hash[:], oldHash) {
			return zero, false, ErrConflict
		}
		out, e := scanSuspendDisposal(tx.QueryRowContext(ctx, `SELECT `+suspendDisposalColumns+` FROM checkpoint_suspend_residue_disposals WHERE operation_id=$1`, old))
		if e != nil {
			return zero, false, e
		}
		return confirmedRelease(out, true, tx.Commit())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, false, err
	}
	// checkpointNode's lock order: quota, node, machine, checkpoint.
	var pool, node string
	if err = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); err != nil {
		return zero, false, ErrUnauthorized
	}
	if err = lockAdmissionNode(ctx, tx, node); err != nil {
		return zero, false, err
	}
	if err = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); err != nil {
		return zero, false, err
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspend_recovery_required' FOR UPDATE`, machine))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, ErrConflict
	}
	if err != nil {
		return zero, false, err
	}
	if r.ProjectID != project || r.NodeID != node {
		return zero, false, ErrConflict
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_suspend_residue_disposals WHERE checkpoint_id=$1)`, r.ID).Scan(&exists); err != nil {
		return zero, false, err
	}
	if exists {
		// One disposal per checkpoint; another key never admits a second.
		return zero, false, ErrConflict
	}
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		return zero, false, err
	}
	_, observation, err := suspendDisposalHeld(ctx, tx, r, "suspend_recovery_required")
	if err != nil {
		return zero, false, err
	}
	var capable bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(capabilities->$2 = '1'::jsonb,false) FROM nodes WHERE id=$1`, node, SuspendResidueDisposalCapability).Scan(&capable); err != nil {
		return zero, false, err
	}
	if !capable {
		return zero, false, ErrConflict
	}
	operation, err := id()
	if err != nil {
		return zero, false, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, false, err
	}
	// The observation's time is the helper's clock, accepted up to 5 s
	// ahead of the control plane's (ObserveCheckpointSuspendRecovery): the
	// command is never issued before it.
	issued := now.UTC()
	if issued.Before(observation.ObservedAt) {
		issued = observation.ObservedAt
	}
	command := hostruntime.SuspendResidueDisposalCommand{Version: 1, OperationID: operation, Observation: observation, IssuedAt: issued}
	if !command.Valid() {
		return zero, false, ErrConflict
	}
	body, err := json.Marshal(command)
	if err != nil {
		return zero, false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.suspend-residue-dispose',$3,$4,$5)`, operation, project, key, hash[:], string(raw)); err != nil {
		return zero, false, err
	}
	out, err := scanSuspendDisposal(tx.QueryRowContext(ctx, `INSERT INTO checkpoint_suspend_residue_disposals(operation_id,checkpoint_id,machine_id,project_id,node_id,issuer_id,command_sha256,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+suspendDisposalColumns, operation, r.ID, machine, project, node, actor, command.SHA256(), string(body)))
	if err != nil {
		return zero, false, err
	}
	if err = observationEvent(ctx, tx, operation, "operation.requested", 0, body); err != nil {
		return zero, false, err
	}
	event := operatorEvent(actor, true, "checkpoint.dispose", suspendResidueDisposalAction, project, machine, operation)
	return confirmedRelease(out, false, audit.RecordAndCommit(ctx, tx, event))
}

// operatorRefusal is the answer to an actor that is not a platform operator:
// the typed ErrPlatformOperatorRequired for a project writer asking about a
// machine of that project, and the project-scoped unknown answer
// (ErrUnauthorized) for anyone else, so a foreign or unknown machine is never
// distinguishable from a refused one (finding F1).
func operatorRefusal(ctx context.Context, tx *sql.Tx, err error, actor, project, machine string) error {
	if !errors.Is(err, ErrUnauthorized) {
		return err
	}
	if member(ctx, tx, actor, project, true) != nil || machineInProject(ctx, tx, project, machine) != nil {
		return ErrUnauthorized
	}
	return ErrPlatformOperatorRequired
}

// suspendDisposalIssuer re-checks, at node delivery, that the disposal's
// issuer is still an enabled platform operator.
func suspendDisposalIssuer(ctx context.Context, tx *sql.Tx, o SuspendResidueDisposalOperation) error {
	return admin(ctx, tx, o.IssuerID)
}

// NextCheckpointSuspendResidueDisposal returns the node's oldest admitted
// disposal without a receipt, or nil. It changes nothing.
func (s *Store) NextCheckpointSuspendResidueDisposal(ctx context.Context, leaf *x509.Certificate) (*SuspendResidueDisposalOperation, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return nil, e
	}
	out, e := scanSuspendDisposal(tx.QueryRowContext(ctx, `SELECT `+suspendDisposalColumns+` FROM checkpoint_suspend_residue_disposals WHERE node_id=$1 AND receipt IS NULL ORDER BY admitted_at,operation_id LIMIT 1`, node))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &out, nil
}

// suspendDisposalNode reads one disposal for the presenting node under
// checkpointNode's locks.
func suspendDisposalNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (SuspendResidueDisposalOperation, CheckpointOperation, error) {
	var zero SuspendResidueDisposalOperation
	var checkpointID string
	if e := tx.QueryRowContext(ctx, `SELECT checkpoint_id FROM checkpoint_suspend_residue_disposals WHERE operation_id=$1`, operation).Scan(&checkpointID); e != nil {
		return zero, CheckpointOperation{}, nodeRecord(e)
	}
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return zero, r, e
	}
	o, e := scanSuspendDisposal(tx.QueryRowContext(ctx, `SELECT `+suspendDisposalColumns+` FROM checkpoint_suspend_residue_disposals WHERE operation_id=$1 FOR UPDATE`, operation))
	if e != nil {
		return zero, r, e
	}
	if o.NodeID != r.NodeID || o.MachineID != r.MachineID || o.ProjectID != r.ProjectID || o.CheckpointID != r.ID {
		return zero, r, ErrConflict
	}
	return o, r, nil
}

// AuthorizeCheckpointSuspendResidueDisposal signs the disposal grant of scope
// linux_checkpoint_suspend_residue_disposal: the command digest, the node, the
// suspend's node generation and the disposal operation, for at most 30 s. It
// re-checks the historical authority and the issuer, and signs nothing once
// the receipt is recorded.
func (s *Store) AuthorizeCheckpointSuspendResidueDisposal(ctx context.Context, leaf *x509.Certificate, operation, hash string) (executiongrant.Grant, error) {
	var g executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return g, ErrInvalid
	}
	if s.signer == nil {
		return g, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return g, e
	}
	defer tx.Rollback()
	o, r, e := suspendDisposalNode(ctx, tx, leaf, operation)
	if e != nil {
		return g, e
	}
	if o.Command.SHA256() != hash || o.Receipt != nil {
		return g, ErrConflict
	}
	if e = suspendDisposalIssuer(ctx, tx, o); e != nil {
		return g, e
	}
	if _, observation, e := suspendDisposalHeld(ctx, tx, r, "suspend_recovery_required"); e != nil {
		return g, e
	} else if !sameCheckpointJSON(observation, o.Command.Observation) {
		return g, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return g, e
	}
	now = now.UTC()
	src := o.Command.Suspend().Source
	g, e = s.signer.SignCheckpoint(executiongrant.CheckpointSuspendResidueDisposalScope, hash, r.NodeID, src.NodeGenerationSHA256, o.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return executiongrant.Grant{}, e
	}
	return g, nil
}

// CompleteCheckpointSuspendResidueDisposal records the helper's receipt
// exactly once: the checkpoint becomes suspend_disposed, the disposal
// operation succeeded and the suspend operation failed with the fixed reason
// suspend_residue_disposed. Every hold stays (machine and checkpoint
// reservation) and the machine stays observed recovery_required until it is
// deleted. Identical bytes are a replay; any other receipt is a conflict.
func (s *Store) CompleteCheckpointSuspendResidueDisposal(ctx context.Context, leaf *x509.Certificate, input hostruntime.SuspendResidueDisposalResult) (SuspendResidueDisposalOperation, bool, error) {
	var zero SuspendResidueDisposalOperation
	if !input.ValidFor(input.Command) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	o, r, e := suspendDisposalNode(ctx, tx, leaf, input.Command.OperationID)
	if e != nil {
		return zero, false, e
	}
	if !sameCheckpointJSON(o.Command, input.Command) {
		return zero, false, ErrConflict
	}
	if o.Receipt != nil {
		if !sameCheckpointJSON(*o.Receipt, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(o, true, tx.Commit())
	}
	m, _, e := suspendDisposalHeld(ctx, tx, r, "suspend_recovery_required")
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5*time.Second)) || m.ObservedRevision == math.MaxInt64 {
		return zero, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	receiptSHA := input.SHA256()
	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_suspend_residue_disposals SET receipt=$2,receipt_sha256=$3,completed_at=$4 WHERE operation_id=$1 AND receipt IS NULL`, o.OperationID, string(raw), receiptSHA, now); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspend_disposed' WHERE id=$1 AND state='suspend_recovery_required'`, r.ID); e != nil {
		return zero, false, e
	}
	reason, _ := json.Marshal(map[string]any{"version": 1, "reason": "suspend_residue_disposed", "checkpoint_id": r.ID, "disposal_operation_id": o.OperationID})
	for _, step := range []struct{ id, status string }{{o.OperationID, "succeeded"}, {r.SuspendCommand.Source.SuspendOperationID, "failed"}} {
		var revision int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status=$2,revision=revision+1,observed_state=$3 WHERE id=$1 AND status IN ('pending','running') RETURNING revision`, step.id, step.status, string(reason)).Scan(&revision); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return zero, false, ErrConflict
			}
			return zero, false, e
		}
		if e = observationEvent(ctx, tx, step.id, "operation.transitioned", revision, reason); e != nil {
			return zero, false, e
		}
	}
	at := now
	o.Receipt, o.CompletedAt = &input, &at
	// The operator families record their admission only; their completion
	// events wait for the written rule of audit design §8 (SEC-07).
	return confirmedRelease(o, false, tx.Commit())
}

// suspendDisposedHold reports, for the delete of machine m, the disposed R4
// checkpoint that lets a recovery_required machine leave service (owner
// decision Q6): the machine is the disposed suspend's source, observed
// recovery_required with desired suspended (or deleted, once the delete is
// admitted), the checkpoint is suspend_disposed with its completed disposal,
// and its reservation is the machine's only unreleased checkpoint hold. It
// returns ok false when the machine has no such checkpoint, and ErrConflict
// when it has one that does not bind.
func suspendDisposedHold(ctx context.Context, tx *sql.Tx, m Machine, desired ...string) (CheckpointOperation, SuspendResidueDisposalOperation, bool, error) {
	var zero CheckpointOperation
	var o SuspendResidueDisposalOperation
	if m.ObservedState != "recovery_required" {
		return zero, o, false, nil
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND state='suspend_disposed' FOR UPDATE`, m.ID))
	if errors.Is(e, sql.ErrNoRows) {
		return zero, o, false, nil
	}
	if e != nil {
		return zero, o, false, e
	}
	o, e = scanSuspendDisposal(tx.QueryRowContext(ctx, `SELECT `+suspendDisposalColumns+` FROM checkpoint_suspend_residue_disposals WHERE checkpoint_id=$1 FOR UPDATE`, r.ID))
	if e != nil {
		return zero, o, false, ErrConflict
	}
	desiredOK := false
	for _, d := range desired {
		desiredOK = desiredOK || m.DesiredState == d
	}
	c := r.SuspendCommand
	if o.Receipt == nil || c == nil || !c.Valid() || r.SuspendReceipt != nil || !desiredOK || c.Source.MachineID != m.ID || c.Source.StartOperationID != m.CurrentOperationID || c.Source.AssignmentID != m.AssignmentID || c.Source.AssignmentEpoch != m.AssignmentEpoch || c.Source.Generation != m.Generation || r.NodeID != m.NodeID {
		return zero, o, false, ErrConflict
	}
	var others bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints c JOIN machine_checkpoint_reservations v ON v.checkpoint_id=c.id WHERE c.machine_id=$1 AND c.id<>$2 AND v.released_at IS NULL)`, m.ID, r.ID).Scan(&others); e != nil {
		return zero, o, false, e
	}
	if others {
		return zero, o, false, ErrConflict
	}
	return r, o, true, nil
}

// releaseSuspendDisposedHold releases the disposed checkpoint's reservation
// at the delete's completion, the terminal receipt (design §7 S5: the holds
// are kept until the delete). The proof names the disposal receipt and the
// delete.
func releaseSuspendDisposedHold(ctx context.Context, tx *sql.Tx, r CheckpointOperation, o SuspendResidueDisposalOperation, deleteOperation string) error {
	proof, _ := json.Marshal(map[string]any{"version": 1, "kind": "checkpoint_suspend_residue_disposal", "checkpoint_id": r.ID, "disposal_operation_id": o.OperationID, "disposal_receipt_sha256": o.Receipt.SHA256(), "delete_operation_id": deleteOperation})
	updated, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$2 WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID, string(proof))
	if e != nil {
		return e
	}
	if n, e := updated.RowsAffected(); e != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

// GetCheckpointSuspendResidueDisposal reads one disposal for the platform
// operator in the project (the residue and store trace are not in the tenant
// view).
func (s *Store) GetCheckpointSuspendResidueDisposal(ctx context.Context, actor, project, machine string) (_ SuspendResidueDisposalOperation, err error) {
	defer unknownIsUnauthorized(&err)
	var zero SuspendResidueDisposalOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return zero, operatorRefusal(ctx, tx, err, actor, project, machine)
	}
	if err = member(ctx, tx, actor, project, true); err != nil {
		return zero, err
	}
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return zero, err
	}
	out, err := scanSuspendDisposal(tx.QueryRowContext(ctx, `SELECT `+suspendDisposalColumns+` FROM checkpoint_suspend_residue_disposals WHERE machine_id=$1 AND project_id=$2`, machine, project))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return out, nil
}
