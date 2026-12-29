package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// checkpointNode locks quota, authenticated node, machine, then checkpoint.
// Historical acknowledgements deliberately do not require fresh qualification.
func checkpointNode(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, id string) (CheckpointOperation, error) {
	var empty CheckpointOperation
	var project, node, machine string
	if e := tx.QueryRowContext(ctx, `SELECT project_id,node_id,machine_id FROM machine_checkpoints WHERE id=$1`, id).Scan(&project, &node, &machine); e != nil {
		return empty, nodeRecord(e)
	}
	// Unlocked pre-check: a certificate that is not this record's current
	// node identity is refused before the project quota row lock, so a
	// foreign or non-authenticating certificate naming a real checkpoint
	// never holds another project's lock (SEC-05 review). It refuses a
	// subset of what authenticate refuses below; authenticate still locks
	// and re-checks.
	if resolved, e := resolveNode(ctx, tx, leaf); e != nil {
		return empty, e
	} else if resolved != node {
		return empty, ErrUnauthorized
	}
	var pool string
	if e := tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, e
	}
	if e := authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	if e := tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR UPDATE`, machine).Scan(&machine); e != nil {
		return empty, e
	}
	if e := rebootUnfenced(ctx, tx, machine); e != nil {
		return empty, e
	}
	return scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, id))
}
func checkpointFreshSuspend(ctx context.Context, tx *sql.Tx, r CheckpointOperation) error {
	if e := member(ctx, tx, r.IssuerID, r.ProjectID, true); e != nil {
		return e
	}
	c, e := execRuntimeDesired(ctx, tx, r.ProjectID, r.MachineID, r.Discovery.Source.StartOperationID, "suspended")
	if e != nil {
		return e
	}
	if c.SHA256() != r.Discovery.Source.StartCommandSHA256 {
		return ErrConflict
	}
	return checkpointNetworkSource(ctx, tx, c)
}
func (s *Store) AuthorizeCheckpointDiscovery(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return empty, e
	}
	if r.State != "discovering" || r.Discovery.SHA256() != hash {
		return empty, ErrConflict
	}
	if e = checkpointFreshSuspend(ctx, tx, r); e != nil {
		return empty, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	until := now.Add(30 * time.Second)
	if r.Discovery.ExpiresAt.Before(until) {
		until = r.Discovery.ExpiresAt
	}
	if !until.After(now) {
		return empty, ErrConflict
	}
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointDiscoveryScope, hash, r.NodeID, r.Discovery.Source.NodeGenerationSHA256, r.Discovery.Source.SuspendOperationID, now, until)
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return g, nil
}
func (s *Store) CompleteCheckpointDiscovery(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointDiscoveryResult) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !input.ValidFor(input.Discovery) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Discovery.CheckpointID)
	if e != nil {
		return empty, false, e
	}
	if input.Discovery.SHA256() != r.Discovery.SHA256() {
		return empty, false, ErrConflict
	}
	if r.SuspendCommand != nil {
		var previous []byte
		if e = tx.QueryRowContext(ctx, `SELECT discovery_result FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&previous); e != nil {
			return empty, false, e
		}
		var old hostruntime.CheckpointDiscoveryResult
		if json.Unmarshal(previous, &old) != nil || !sameCheckpointJSON(old, input) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if r.State != "discovering" {
		return empty, false, ErrConflict
	}
	if e = checkpointFreshSuspend(ctx, tx, r); e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if !now.Before(r.Discovery.ExpiresAt) || input.ObservedAt.After(now.Add(5*time.Second)) {
		return empty, false, ErrConflict
	}
	c := hostruntime.SuspendCommand{ColdOrigin: r.Discovery.ColdOrigin, Version: 1, CheckpointID: r.ID, Source: r.Discovery.Source, Resources: r.Discovery.Resources, Compatibility: input.Compatibility, Network: input.Network, IssuedAt: now}
	if !c.Valid() {
		return empty, false, ErrInvalid
	}
	result, _ := json.Marshal(input)
	command, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspending',discovery_result=$2,suspend_command=$3 WHERE id=$1`, r.ID, string(result), string(command)); e != nil {
		return empty, false, e
	}
	r.State = "suspending"
	r.SuspendCommand = &c
	return confirmedRelease(r, false, tx.Commit())
}
func (s *Store) AuthorizeSuspend(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return empty, e
	}
	if r.State != "suspending" || r.SuspendCommand == nil || r.SuspendCommand.SHA256() != hash {
		return empty, ErrConflict
	}
	if e = checkpointFreshSuspend(ctx, tx, r); e != nil {
		return empty, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, hash, r.NodeID, r.Discovery.Source.NodeGenerationSHA256, r.Discovery.Source.SuspendOperationID, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return g, nil
}
func (s *Store) CompleteSuspend(ctx context.Context, leaf *x509.Certificate, input hostruntime.SuspendResult) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.CheckpointID)
	if e != nil {
		return empty, false, e
	}
	if r.SuspendCommand == nil || !input.ValidFor(*r.SuspendCommand) {
		return empty, false, ErrConflict
	}
	if r.SuspendReceipt != nil {
		if !sameCheckpointJSON(r.SuspendReceipt, input) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if r.State != "suspending" {
		return empty, false, ErrConflict
	}
	var current, desired string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired); e != nil {
		return empty, false, e
	}
	if current != r.Discovery.Source.StartOperationID || desired != "suspended" {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='suspended',suspend_receipt=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL`, r.MachineID); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='suspended',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1`, r.MachineID); e != nil {
		return empty, false, e
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.Discovery.Source.SuspendOperationID, string(raw)).Scan(&revision); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, r.Discovery.Source.SuspendOperationID, "operation.transitioned", revision, raw); e != nil {
		return empty, false, e
	}
	r.State = "suspended"
	r.SuspendReceipt = &input
	// SEC-07 completion (design §4.1): the node's receipt settles the suspend.
	hash := sha256.Sum256(raw)
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, r.NodeID, "machine.suspend", r.ProjectID, r.MachineID, r.Discovery.Source.SuspendOperationID, hash[:])))
}

func (s *Store) AuthorizeResume(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return empty, e
	}
	if (r.State != "resuming" || r.RefusalObservation != nil) || r.ResumeCommand == nil || r.ResumeCommand.SHA256() != hash {
		return empty, ErrConflict
	}
	var issuer string
	if e = tx.QueryRowContext(ctx, `SELECT resume_issuer_id FROM machine_checkpoints WHERE id=$1`, id).Scan(&issuer); e != nil {
		return empty, e
	}
	if e = member(ctx, tx, issuer, r.ProjectID, true); e != nil {
		return empty, e
	}
	var current, desired string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired); e != nil {
		return empty, e
	}
	if current != r.ResumeCommand.OperationID || desired != "running" {
		return empty, ErrConflict
	}
	if e = checkpointJournalClear(ctx, tx, r.ID); e != nil {
		return empty, e
	}
	if e = checkpointResumeEligible(ctx, tx, *r.ResumeCommand); e != nil {
		return empty, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5) ON CONFLICT(operation_id) DO NOTHING`, r.ResumeCommand.OperationID, r.MachineID, r.ResumeCommand.AssignmentID, r.NodeID, hash); e != nil {
		return empty, e
	}
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointResumeScope, hash, r.NodeID, r.ResumeCommand.NodeGeneration, r.ResumeCommand.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return g, nil
}
func (s *Store) CompleteResume(ctx context.Context, leaf *x509.Certificate, input hostruntime.ResumeResult) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Command.Manifest.CheckpointID)
	if e != nil {
		return empty, false, e
	}
	if r.ResumeCommand == nil || r.ResumeCommand.CheckpointResume == nil || !input.ValidFor(*r.ResumeCommand.CheckpointResume) {
		return empty, false, ErrConflict
	}
	if r.ResumeReceipt != nil {
		oldRaw, _ := json.Marshal(r.ResumeReceipt)
		newRaw, _ := json.Marshal(input)
		if !bytes.Equal(oldRaw, newRaw) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if e = checkpointJournalClear(ctx, tx, r.ID); e != nil {
		return empty, false, e
	}
	if r.State != "resuming" && r.State != "aborting" {
		return empty, false, ErrConflict
	}
	var current string
	if e = tx.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, r.MachineID).Scan(&current); e != nil {
		return empty, false, e
	}
	if current != r.ResumeCommand.OperationID {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if r.State == "aborting" {
		if r.AbortCommand == nil || r.AbortReceipt != nil {
			return empty, false, ErrConflict
		}
		var rev int64
		if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='failed',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.AbortCommand.OperationID, string(raw)).Scan(&rev); e != nil {
			return empty, false, e
		}
		if e = observationEvent(ctx, tx, r.AbortCommand.OperationID, "operation.transitioned", rev, raw); e != nil {
			return empty, false, e
		}
	}

	if _, e = tx.ExecContext(ctx, `UPDATE checkpoint_resume_attempts SET resume_receipt=$2 WHERE operation_id=$1`, r.ResumeCommand.OperationID, string(raw)); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='running',resume_receipt=$2 WHERE id=$1`, r.ID, string(raw)); e != nil {
		return empty, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if input.CompletedAt.After(now.Add(5 * time.Second)) {
		return empty, false, ErrInvalid
	}
	// Resume is a dedicated execution path, but its exact verified runtime must
	// enter the ordinary observation lineage for liveness, stop, and next suspend.
	var observedRevision int64
	if e = recordRunningInterval(ctx, tx, r.MachineID, input.Command.Identity.MachineGeneration); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `UPDATE machines SET observed_state='running',observed_at=$3,observed_revision=observed_revision+1,runtime_started_at=$2 WHERE id=$1 RETURNING observed_revision`, r.MachineID, input.Status.StartedAt, input.CompletedAt).Scan(&observedRevision); e != nil {
		return empty, false, e
	}
	observation := RuntimeObservation{ReportKey: r.ResumeCommand.OperationID, OperationID: r.ResumeCommand.OperationID, CommandSHA256: r.ResumeCommand.SHA256(), ObservedAt: input.CompletedAt, Status: input.Status}
	report, _ := json.Marshal(observation)
	reportHash := sha256.Sum256(report)
	receipt := ObservationReceipt{ReportKey: observation.ReportKey, OperationID: observation.OperationID, MachineID: r.MachineID, NodeID: r.NodeID, CommandSHA: observation.CommandSHA256, ReportedState: "running", ObservedState: "running", Applied: true, ReceivedAt: now, ReservationsHeld: true}
	observedReceipt, _ := json.Marshal(receipt)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,applied_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, observation.OperationID, observation.ReportKey, r.MachineID, r.NodeID, reportHash[:], string(report), string(observedReceipt), observedRevision); e != nil {
		return empty, false, e
	}
	var receivedHash string
	if e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3`, observation.OperationID, r.ResumeCommand.AssignmentID, r.NodeID).Scan(&receivedHash); e != nil {
		return empty, false, e
	}
	if receivedHash != observation.CommandSHA256 {
		return empty, false, ErrConflict
	}
	var revision int64
	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, r.ResumeCommand.OperationID, string(raw)).Scan(&revision); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, r.ResumeCommand.OperationID, "operation.transitioned", revision, raw); e != nil {
		return empty, false, e
	}
	r.State = "running"
	r.ResumeReceipt = &input
	// SEC-07 completion (design §4.1): the node's receipt settles the resume.
	hash := sha256.Sum256(raw)
	return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, completionEvent(leaf, r.NodeID, "machine.resume", r.ProjectID, r.MachineID, r.ResumeCommand.OperationID, hash[:])))
}

// NextCheckpoint returns durable work only. Each execution still needs its fresh
// action-specific grant; this lookup cannot bypass current authority checks.
func (s *Store) NextCheckpoint(ctx context.Context, leaf *x509.Certificate) (*CheckpointOperation, error) {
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
	var id string
	e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE node_id=$1 AND state IN ('discovering','suspending','resuming','cleaning','aborting','collecting','resume_retiring','suspend_aborting')
 AND (state<>'cleaning' OR `+checkpointCleanupUnheld+`)
 AND (state<>'resuming' OR (refusal_observation IS NULL AND NOT EXISTS(SELECT 1 FROM checkpoint_damage_diagnoses d WHERE d.checkpoint_id=machine_checkpoints.id AND d.class=$4))) AND (state<>'discovering' OR discovery_expires_at>clock_timestamp()) AND (state<>'suspend_aborting' OR ($2 AND EXISTS(SELECT 1 FROM nodes n WHERE n.id=$1 AND COALESCE(n.capabilities->$3 = '1'::jsonb,false)))) ORDER BY CASE WHEN state IN ('cleaning','aborting','collecting','resume_retiring','suspend_aborting') THEN 0 ELSE 1 END,created_at,id LIMIT 1`, node, s.suspendAbortEnabled, SuspendAbortCapability, checkpoint.DamageUnclassified).Scan(&id)
	if e == sql.ErrNoRows {
		return nil, tx.Commit()
	}
	if e != nil {
		return nil, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, id))
	if e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &r, nil
}
