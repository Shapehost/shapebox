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
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

func (s *Store) DeleteCheckpointMachine(ctx context.Context, actor, project, machine, key string) (result CheckpointOperation, replay bool, admissionErr error) {
	defer unknownIsUnauthorized(&admissionErr)
	var empty CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(machine) || !text(key, 256) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer func() { admissionErr = rollbackAdmission(tx, admissionErr) }()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	raw, _ := json.Marshal(map[string]string{"machine_id": machine})
	hash := sha256.Sum256(raw)
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-delete:"+project+":"+key); e != nil {
		return empty, false, e
	}
	var op string
	var previous []byte
	e = tx.QueryRowContext(ctx, `SELECT id,request_sha256 FROM operations WHERE project_id=$1 AND action='machine.checkpoint.delete' AND idempotency_key=$2`, project, key).Scan(&op, &previous)
	if e == nil {
		if !bytes.Equal(previous, hash[:]) {
			return empty, false, ErrConflict
		}
		r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE cleanup_operation_id=$1 OR id=(SELECT f.checkpoint_id FROM checkpoint_damage_fences f WHERE f.deletion_operation_id=$1)`, op))
		if e != nil {
			return empty, false, e
		}
		r.AdmissionOperationID = op
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	var pool, node string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1 AND project_id=$2`, machine, project).Scan(&node); e != nil {
		return empty, false, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&node); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 FOR UPDATE`, machine))
	if e != nil {
		return empty, false, e
	}
	// CKP-10 S2: a fenced damaged checkpoint has its own delete
	// (checkpoint_damage_fence.go); every other path below refuses it.
	if m.ObservedState == "checkpoint_damaged" || m.ObservedState == "checkpoint_lost" || m.ObservedState == "awaiting_operator_disposal" {
		if e = rebootUnfenced(ctx, tx, machine); e != nil {
			return empty, false, e
		}
		r, op, e := s.deleteDamagedCheckpointMachine(ctx, tx, project, key, hash[:], raw, m)
		if e != nil {
			return empty, false, e
		}
		r.AdmissionOperationID = op
		return confirmedRelease(r, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "checkpoint.machine.delete", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("checkpoint_id", r.ID)))
	}
	var cold *CheckpointColdOperation
	coldRow, coldErr := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, machine))
	if coldErr == nil {
		if coldRow.SourceCleanupReceipt != nil {
			current, err := loadCommand(ctx, tx, node, m.CurrentOperationID)
			if err != nil {
				return empty, false, err
			}
			if _, err = coldOriginForCommand(ctx, tx, current); err != nil {
				return empty, false, err
			}
		} else {
			if coldRow.Command.OperationID != m.CurrentOperationID || coldRow.SourceCleanupReceipt != nil || !((coldRow.Receipt != nil && m.DesiredState == "stopped" && m.ObservedState == "stopped") || (coldRow.DisposalReceipt != nil && m.DesiredState == "suspended" && m.ObservedState == "cold_disposed") || (coldRow.LaunchRecoveryReceipt != nil && m.DesiredState == "suspended" && m.ObservedState == "cold_target_recovered") || (coldRow.ContainedRecoveryReceipt != nil && m.DesiredState == "suspended" && m.ObservedState == "cold_contained_recovered")) {
				return empty, false, ErrConflict
			}
			cold = &coldRow
		}
	} else if !errors.Is(coldErr, sql.ErrNoRows) {
		return empty, false, coldErr
	}
	aborted := m.ObservedState == "resume_refused" && m.DesiredState == "suspended"
	recovery := m.ObservedState == "recovery_required" && m.DesiredState == "running"
	if cold == nil && !recovery && !aborted && ((m.ObservedState != "stopped" && m.ObservedState != "suspended") || (m.DesiredState != "stopped" && m.DesiredState != "suspended")) {
		return empty, false, ErrConflict
	}
	rows, e := tx.QueryContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id FOR UPDATE`, machine)
	if e != nil {
		return empty, false, e
	}
	var pins []hostruntime.CheckpointPin
	var checkpoints []CheckpointOperation
	var anchor CheckpointOperation
	var recoveryAnchor *CheckpointOperation
	for rows.Next() {
		r, err := scanCheckpoint(rows)
		if err != nil {
			rows.Close()
			return empty, false, err
		}
		checkpoints = append(checkpoints, r)
		// CKP-105 S4: a settled suspend abort published nothing and holds
		// nothing; like a canceled discovery it pins no checkpoint.
		if r.State == "suspend_aborted" {
			continue
		}
		if r.State == "retired" {
			if r.CollectReceipt != nil {
				if r.CollectCommand == nil || !r.CollectReceipt.ValidFor(*r.CollectCommand) || r.SuspendReceipt == nil || r.CollectCommand.Target.Manifest.SHA256() != r.SuspendReceipt.Manifest.SHA256() {
					rows.Close()
					return empty, false, ErrConflict
				}
				pins = append(pins, hostruntime.CheckpointPin{CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256()})
			}
			continue
		}
		if r.SuspendReceipt == nil || r.State == "discovering" || r.State == "suspending" || r.State == "resuming" || r.State == "cleaning" || r.State == "collecting" {
			rows.Close()
			return empty, false, ErrConflict
		}
		if r.ResumeCommand != nil && r.ResumeCommand.OperationID == m.CurrentOperationID {
			copy := r
			recoveryAnchor = &copy
		}
		pins = append(pins, hostruntime.CheckpointPin{CheckpointID: r.ID, ManifestSHA256: r.SuspendReceipt.Manifest.SHA256()})
		if anchor.ID == "" || r.CreatedAt.After(anchor.CreatedAt) {
			anchor = r
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return empty, false, e
	}
	var disposals []checkpoint.ResumeRetirementDisposalReference
	for _, cp := range checkpoints {
		refs, err := checkpointDisposalReferences(ctx, tx, cp)
		if err != nil {
			return empty, false, err
		}
		disposals = append(disposals, refs...)
	}
	if len(pins) == 0 {
		return empty, false, ErrConflict
	}
	if recovery {
		if recoveryAnchor == nil || recoveryAnchor.RecoveryObservation == nil || recoveryAnchor.RecoveryProbe == nil || !recoveryAnchor.RecoveryObservation.ValidFor(*recoveryAnchor.RecoveryProbe) || !sameCheckpointJSON(recoveryAnchor.RecoveryProbe.Resume, recoveryAnchor.ResumeReceipt) {
			return empty, false, ErrConflict
		}
		if _, e = checkpointRecoveryCurrent(ctx, tx, *recoveryAnchor); e != nil {
			return empty, false, e
		}
		// Guest file-release receipts cannot be fabricated from executor death.
		// This bounded recovery path does not resolve outstanding transfer holds.
		var files bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&files); e != nil {
			return empty, false, e
		}
		if files {
			return empty, false, ErrConflict
		}
		anchor = *recoveryAnchor
	}
	if aborted {
		if recoveryAnchor == nil || recoveryAnchor.State != "aborted" || recoveryAnchor.AbortReceipt == nil || recoveryAnchor.AbortCommand == nil || !recoveryAnchor.AbortReceipt.ValidFor(*recoveryAnchor.AbortCommand) {
			return empty, false, ErrConflict
		}
		anchor = *recoveryAnchor
		var files bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&files); e != nil {
			return empty, false, e
		}
		if files {
			return empty, false, ErrConflict
		}
	}
	if cold != nil {
		if anchor.ID != cold.CheckpointID || anchor.AbortReceipt == nil || !sameCheckpointJSON(anchor.AbortReceipt, cold.Command.CheckpointColdRecovery.Abort) {
			return empty, false, ErrConflict
		}
		var files bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM file_transfers WHERE machine_id=$1 AND body->>'phase' NOT IN('released','committed','canceled'))`, machine).Scan(&files); e != nil {
			return empty, false, e
		}
		if files {
			return empty, false, ErrConflict
		}
	}
	c, e := loadCommand(ctx, tx, node, m.CurrentOperationID)
	if e != nil {
		return empty, false, e
	}
	op, e = id()
	if e != nil {
		return empty, false, e
	}
	cleanup := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: op, MachineID: machine, NodeID: node, NodeGenerationSHA256: c.NodeGeneration, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(), DiskOwnerOperationID: anchor.Discovery.Source.DiskOwnerOperationID, ProfileSHA256: anchor.Discovery.Source.ProfileSHA256, Checkpoints: pins}
	if len(disposals) > 0 {
		cleanup.Version = 2
		cleanup.ResumeDisposals = disposals
	}
	if recoveryAnchor != nil && recoveryAnchor.State == "resume_retryable" {
		// The consumed failed attempt never became a runtime. The exact source
		// named by its authenticated suspend receipt remains the cleanup anchor.
		if recoveryAnchor.ResumeCommand == nil || recoveryAnchor.ResumeCommand.CheckpointResume == nil || recoveryAnchor.SuspendReceipt == nil || len(disposals) == 0 {
			return empty, false, ErrConflict
		}
		// Completion binds the machine through this anchor's failed attempt
		// (checkpointCleanupMachineCommand), so the anchor must be the row.
		if anchor.ID != recoveryAnchor.ID {
			return empty, false, ErrConflict
		}
		source := recoveryAnchor.ResumeCommand.CheckpointResume.Manifest.Source
		cleanup.StartOperationID = source.StartOperationID
		cleanup.StartCommandSHA256 = source.StartCommandSHA256
	}
	if cold != nil {
		cleanup.Cold = cold.Receipt
		cleanup.Disposal = cold.DisposalReceipt
		cleanup.LaunchRecovery = cold.LaunchRecoveryReceipt
		cleanup.ContainedRecovery = cold.ContainedRecoveryReceipt
	}
	if aborted || cold != nil {
		cleanup.Abort = anchor.AbortReceipt
		cleanup.StartOperationID = anchor.Discovery.Source.StartOperationID
		cleanup.StartCommandSHA256 = anchor.Discovery.Source.StartCommandSHA256
	}
	if !cleanup.Valid() {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint.delete',$3,$4,$5)`, op, project, key, hash[:], string(raw)); e != nil {
		return empty, false, e
	}
	command, _ := json.Marshal(cleanup)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET state='cleaning',cleanup_operation_id=$2,cleanup_command=$3 WHERE id=$1`, anchor.ID, op, string(command)); e != nil {
		return empty, false, e
	}
	if cold == nil || cold.DisposalReceipt != nil || cold.LaunchRecoveryReceipt != nil || cold.ContainedRecoveryReceipt != nil {
		if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='deleted',desired_revision=desired_revision+1 WHERE id=$1`, machine); e != nil {
			return empty, false, e
		}
	}
	if e = observationEvent(ctx, tx, op, "operation.requested", 0, command); e != nil {
		return empty, false, e
	}
	anchor.State = "cleaning"
	anchor.CleanupCommand = &cleanup
	anchor.AdmissionOperationID = op
	return confirmedRelease(anchor, false, audit.RecordAndCommit(ctx, tx, audit.User(actor, "checkpoint.machine.delete", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("checkpoint_id", anchor.ID)))
}

// A pending inspection holds ordinary cleanup even if its grant expires or
// the result never arrives. Match each identity independently so command
// drift cannot turn a held delete back into ordinary work.
const checkpointCleanupUnheld = `NOT EXISTS (
 SELECT 1 FROM checkpoint_cleanup_inspections i
 WHERE i.checkpoint_id=machine_checkpoints.id
    OR i.machine_id=machine_checkpoints.machine_id
    OR i.operation_id=machine_checkpoints.cleanup_operation_id
)`

// Call only after checkpointNode has locked the machine and checkpoint.
func requireCleanupUnheld(ctx context.Context, tx *sql.Tx, r CheckpointOperation) error {
	var clear bool
	err := tx.QueryRowContext(ctx, `SELECT `+checkpointCleanupUnheld+`
 AND NOT EXISTS (SELECT 1 FROM checkpoint_cleanup_inspections WHERE operation_id=$2 OR machine_id=$3)
 FROM machine_checkpoints WHERE id=$1`, r.ID, r.CleanupCommand.OperationID, r.CleanupCommand.MachineID).Scan(&clear)
	if err != nil {
		return err
	}
	if !clear {
		return ErrConflict
	}
	return nil
}

func (s *Store) AuthorizeCheckpointCleanup(ctx context.Context, leaf *x509.Certificate, id, hash string) (executiongrant.Grant, error) {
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
	if r.CleanupCommand == nil || r.CleanupCommand.SHA256() != hash || (r.State != "cleaning" && r.CleanupReceipt == nil) {
		return empty, ErrConflict
	}
	if e = requireCleanupUnheld(ctx, tx, r); e != nil {
		return empty, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, e
	}
	now = now.UTC()
	c := r.CleanupCommand
	g, e := s.signer.SignCheckpoint(executiongrant.CheckpointCleanupScope, hash, c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, now.Add(30*time.Second))
	if e != nil {
		return empty, e
	}
	return confirmedResult(g, tx.Commit())
}
func (s *Store) CompleteCheckpointCleanup(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointCleanupResult) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !input.ValidFor(input.Command) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	var id string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE cleanup_operation_id=$1`, input.Command.OperationID).Scan(&id); e != nil {
		// An unknown cleanup gets the answer another node's gets from
		// checkpointNode, not 503 (SEC-66, the SEC-61 rule).
		return empty, false, nodeRecord(e)
	}
	r, e := checkpointNode(ctx, tx, leaf, id)
	if e != nil {
		return empty, false, e
	}
	if r.CleanupCommand == nil || !input.ValidFor(*r.CleanupCommand) {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(input)
	if r.CleanupReceipt != nil {
		old, _ := json.Marshal(r.CleanupReceipt)
		if !bytes.Equal(old, raw) {
			return empty, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if r.State != "cleaning" {
		return empty, false, ErrConflict
	}
	if e = requireCleanupUnheld(ctx, tx, r); e != nil {
		return empty, false, e
	}
	for _, pin := range input.Command.Checkpoints {
		prior, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 FOR UPDATE`, pin.CheckpointID, r.MachineID))
		if err != nil {
			return empty, false, err
		}
		if prior.CollectReceipt != nil {
			if prior.State != "retired" || prior.CollectCommand == nil || !prior.CollectReceipt.ValidFor(*prior.CollectCommand) || prior.CollectCommand.Target.Manifest.SHA256() != pin.ManifestSHA256 {
				return empty, false, ErrConflict
			}
			var released bool
			var release []byte
			if err = tx.QueryRowContext(ctx, `SELECT released_at IS NOT NULL,release_receipt FROM machine_checkpoint_reservations WHERE checkpoint_id=$1`, pin.CheckpointID).Scan(&released, &release); err != nil {
				return empty, false, err
			}
			var recorded hostruntime.CheckpointCollectResult
			if !released || json.Unmarshal(release, &recorded) != nil || !sameCheckpointJSON(recorded, prior.CollectReceipt) {
				return empty, false, ErrConflict
			}
			continue
		}
		if e = releaseSuccessfulResumeCopy(ctx, tx, prior, input); e != nil {
			return empty, false, e
		}
		result, e := tx.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET released_at=clock_timestamp(),release_receipt=$3 WHERE checkpoint_id=$1 AND released_at IS NULL AND EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.id=$1 AND c.machine_id=$2)`, pin.CheckpointID, r.MachineID, string(raw))
		if e != nil {
			return empty, false, e
		}
		n, e := result.RowsAffected()
		if e != nil || n != 1 {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoints SET state='retired' WHERE id=$1`, pin.CheckpointID); e != nil {
			return empty, false, e
		}
	}
	if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoints SET cleanup_receipt=$2 WHERE id=$1 AND cleanup_receipt IS NULL`, id, string(raw)); e != nil {
		return empty, false, e
	}
	if input.Command.ContainedRecovery != nil {
		cold, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, r.MachineID))
		if e != nil {
			return empty, false, e
		}
		if cold.ContainedRecoveryReceipt == nil || !sameCheckpointJSON(cold.ContainedRecoveryReceipt, input.Command.ContainedRecovery) || cold.Receipt != nil || cold.SourceCleanupReceipt != nil {
			return empty, false, ErrConflict
		}
		var current, desired, observed string
		if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired, &observed); e != nil {
			return empty, false, e
		}
		if current != cold.OperationID || desired != "deleted" || observed != "cold_contained_recovered" {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2,source_disk_released_at=clock_timestamp() WHERE operation_id=$1`, cold.OperationID, string(raw)); e != nil {
			return empty, false, e
		}
		released, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL`, r.MachineID)
		if e != nil {
			return empty, false, e
		}
		count, e := released.RowsAffected()
		if e != nil || count != 1 {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machines SET observed_state='deleted',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1`, r.MachineID); e != nil {
			return empty, false, e
		}

	} else if input.Command.LaunchRecovery != nil {
		cold, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, r.MachineID))
		if e != nil {
			return empty, false, e
		}
		if cold.LaunchRecoveryReceipt == nil || !sameCheckpointJSON(cold.LaunchRecoveryReceipt, input.Command.LaunchRecovery) || cold.Receipt != nil || cold.SourceCleanupReceipt != nil {
			return empty, false, ErrConflict
		}
		var current, desired, observed string
		if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired, &observed); e != nil {
			return empty, false, e
		}
		if current != cold.OperationID || desired != "deleted" || observed != "cold_target_recovered" {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2,source_disk_released_at=clock_timestamp() WHERE operation_id=$1`, cold.OperationID, string(raw)); e != nil {
			return empty, false, e
		}
		released, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL`, r.MachineID)
		if e != nil {
			return empty, false, e
		}
		count, e := released.RowsAffected()
		if e != nil || count != 1 {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machines SET observed_state='deleted',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1`, r.MachineID); e != nil {
			return empty, false, e
		}

	} else if input.Command.Disposal != nil {
		cold, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, r.MachineID))
		if e != nil {
			return empty, false, e
		}
		if cold.DisposalReceipt == nil || !sameCheckpointJSON(cold.DisposalReceipt, input.Command.Disposal) || cold.Receipt != nil || cold.SourceCleanupReceipt != nil {
			return empty, false, ErrConflict
		}
		var current, desired, observed string
		if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired, &observed); e != nil {
			return empty, false, e
		}
		if current != cold.OperationID || desired != "deleted" || observed != "cold_disposed" {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2,source_disk_released_at=clock_timestamp() WHERE operation_id=$1`, cold.OperationID, string(raw)); e != nil {
			return empty, false, e
		}
		released, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL`, r.MachineID)
		if e != nil {
			return empty, false, e
		}
		count, e := released.RowsAffected()
		if e != nil || count != 1 {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machines SET observed_state='deleted',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1`, r.MachineID); e != nil {
			return empty, false, e
		}
	} else if input.Command.Cold != nil {
		cold, e := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, r.MachineID))
		if e != nil {
			return empty, false, e
		}
		if cold.Receipt == nil || !sameCheckpointJSON(cold.Receipt, input.Command.Cold) || cold.SourceCleanupReceipt != nil {
			return empty, false, ErrConflict
		}
		var current, desired, observed string
		if e = tx.QueryRowContext(ctx, `SELECT current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, r.MachineID).Scan(&current, &desired, &observed); e != nil {
			return empty, false, e
		}
		if current != cold.OperationID || desired != "stopped" || observed != "stopped" {
			return empty, false, ErrConflict
		}
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2,source_disk_released_at=clock_timestamp() WHERE operation_id=$1`, cold.OperationID, string(raw)); e != nil {
			return empty, false, e
		}
	} else {
		// The machine row is bound by this cleanup: admission set it
		// desired 'deleted', and its current operation is the one the anchor
		// names. Exactly one reservation and one machine row, or nothing.
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machine_reservations SET compute_released_at=COALESCE(compute_released_at,clock_timestamp()),released_at=clock_timestamp() WHERE machine_id=$1 AND released_at IS NULL`, r.MachineID); e != nil {
			return empty, false, e
		}
		current, _ := checkpointCleanupMachineCommand(r, input.Command)
		if e = checkpointCleanupExecOne(ctx, tx, `UPDATE machines SET observed_state='deleted',observed_at=clock_timestamp(),observed_revision=observed_revision+1 WHERE id=$1 AND current_operation_id=$2 AND desired_state='deleted'`, r.MachineID, current); e != nil {
			return empty, false, e
		}
	}
	var revision int64

	if e = tx.QueryRowContext(ctx, `UPDATE operations SET status='succeeded',revision=revision+1,observed_state=$2 WHERE id=$1 RETURNING revision`, input.Command.OperationID, string(raw)).Scan(&revision); e != nil {
		return empty, false, e
	}
	if e = observationEvent(ctx, tx, input.Command.OperationID, "operation.transitioned", revision, raw); e != nil {
		return empty, false, e
	}
	r.State = "retired"
	r.CleanupReceipt = &input
	return confirmedRelease(r, false, tx.Commit())
}

// ErrCheckpointCleanupBinding refuses a checkpoint cleanup completion whose
// machine, reservation or checkpoint write did not match exactly one row. The
// transaction rolls back, so nothing is released or marked deleted.
var ErrCheckpointCleanupBinding = fmt.Errorf("%w: checkpoint cleanup completion is not bound to exactly one row", ErrConflict)

func checkpointCleanupExecOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, e := tx.ExecContext(ctx, query, args...)
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrCheckpointCleanupBinding
	}
	return nil
}

// CleanupMatchesMachine checks inventory identities against a checkpoint
// cleanup command. Callers must verify the removal receipt separately.
// Cold recovery can transfer disk ownership away from the creation operation.
func (r CheckpointOperation) CleanupMatchesMachine(m Machine) bool {
	c := r.CleanupCommand
	if c == nil || c.MachineID != m.ID || c.NodeID != m.NodeID ||
		c.OperationID != m.LifecycleOperationID {
		return false
	}
	current, _ := checkpointCleanupMachineCommand(r, *c)
	return current != "" && current == m.CurrentOperationID
}

// checkpointCleanupMachineCommand is the machine's current operation, and its
// command digest, that the cleanup anchored by anchor completes. A retryable
// delete (CKP-112) names the source start as StartOperationID, but its machine
// is still on the consumed failed attempt: the anchor's resume, whose
// retirement receipt names it and whose manifest source is the command's start.
// Every other shape is checkpointCleanupCurrentOperation.
func checkpointCleanupMachineCommand(anchor CheckpointOperation, c hostruntime.CheckpointCleanupCommand) (string, string) {
	if c.Abort == nil && c.Cold == nil && c.Disposal == nil && c.LaunchRecovery == nil && c.ContainedRecovery == nil && c.Version == 2 && len(c.ResumeDisposals) > 0 &&
		anchor.ResumeCommand != nil && anchor.ResumeCommand.CheckpointResume != nil && anchor.ResumeRetirementReceipt != nil &&
		anchor.ResumeRetirementReceipt.Command.Resume.Identity.OperationID == anchor.ResumeCommand.OperationID &&
		anchor.ResumeCommand.OperationID != c.StartOperationID {
		source := anchor.ResumeCommand.CheckpointResume.Manifest.Source
		if source.StartOperationID == c.StartOperationID && source.StartCommandSHA256 == c.StartCommandSHA256 {
			return anchor.ResumeCommand.OperationID, anchor.ResumeCommand.SHA256()
		}
	}
	return checkpointCleanupCurrentOperation(c), checkpointCleanupCurrentHash(c)
}

func checkpointCleanupCurrentOperation(c hostruntime.CheckpointCleanupCommand) string {
	if c.ContainedRecovery != nil {
		return c.ContainedRecovery.Command.Cold.Identity.OperationID
	}
	if c.LaunchRecovery != nil {
		return c.LaunchRecovery.Command.Cold.Identity.OperationID
	}
	if c.Disposal != nil {
		return c.Disposal.Command.Cold.Identity.OperationID
	}
	if c.Cold != nil {
		return c.Cold.Command.Identity.OperationID
	}
	if c.Abort != nil {
		return c.Abort.Command.Resume.Identity.OperationID
	}
	return c.StartOperationID
}
