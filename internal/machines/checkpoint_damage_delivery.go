package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type pendingDamageRecovery struct {
	leaf     *x509.Certificate
	envelope damageRecoveryEnvelope
}

// pendingDamageIDs lists only this node's operation IDs. A caller advances
// after the last ID even when one request is on hold, then starts a new
// pass after an empty page. Each delivery takes its own transaction.
func (s *Store) pendingDamageIDs(ctx context.Context, leaf *x509.Certificate, after string) ([]string, error) {
	if after != "" && !commandID.MatchString(after) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return nil, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return nil, err
	}
	ids, err := damageIDPage(ctx, tx, node, after)
	if err != nil {
		return nil, err
	}
	return confirmedResult(ids, tx.Commit())
}

func damageIDPage(ctx context.Context, tx *sql.Tx, node, after string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.recovery_operation_id FROM checkpoint_damage_fences f
 JOIN operations o ON o.id=f.recovery_operation_id AND o.project_id=f.project_id
 WHERE f.node_id=$1 AND f.recovery_result IS NULL AND f.recovery_operation_id>$2 AND o.action='machine.checkpoint.damage-recover' AND o.status='pending'
 ORDER BY f.recovery_operation_id LIMIT 32`, node, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		if !commandID.MatchString(id) {
			return nil, ErrConflict
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

// loadDamageRecovery returns preparation data only. It cannot authorize
// execution. Signing repeats the locked checks for the exact ID.
func (s *Store) loadDamageRecovery(ctx context.Context, leaf *x509.Certificate, operation string) (*damageRecoveryEnvelope, error) {
	if !commandID.MatchString(operation) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	e, err := lockedDamageRecovery(ctx, tx, leaf, operation)
	if err != nil {
		return nil, err
	}
	return confirmedResult(e, tx.Commit())
}

// DamageRecoveryDelivery carries a cursor even when the owner is held.
// No private machine preimage or execution grant leaves this lookup.
type DamageRecoveryDelivery struct {
	OperationID string                                       `json:"operation_id"`
	Command     *hostruntime.CheckpointDamageRecoveryCommand `json:"command,omitempty"`
}

func (s *Store) NextDamageRecovery(ctx context.Context, leaf *x509.Certificate, after string) (*DamageRecoveryDelivery, error) {
	ids, err := s.pendingDamageIDs(ctx, leaf, after)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	out := &DamageRecoveryDelivery{OperationID: ids[0]}
	e, err := s.loadDamageRecovery(ctx, leaf, out.OperationID)
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrConflict) || errors.Is(err, ErrNoCapacity) {
		// A writer may have lost access, or the machine may have
		// changed. Reauthenticate before returning even the cursor.
		if _, check := s.pendingDamageIDs(ctx, leaf, out.OperationID); check != nil {
			return nil, check
		}
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.Command = &e.Recovery
	return out, nil
}

// AuthorizeDamageRecovery repeats eligibility checks inside the signing
// transaction. Request a new grant only at a helper verification boundary.
func (s *Store) AuthorizeDamageRecovery(ctx context.Context, leaf *x509.Certificate, checkpointID, operation, hash, challenge string) (executiongrant.Grant, error) {
	var zero executiongrant.Grant
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	if !commandID.MatchString(checkpointID) || !commandID.MatchString(operation) || !commandHash.MatchString(hash) || !executiongrant.ValidDamageChallenge(challenge) {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return zero, err
	}
	var assigned sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT f.recovery_operation_id FROM machine_checkpoints k
 LEFT JOIN checkpoint_damage_fences f ON f.checkpoint_id=k.id AND f.node_id=k.node_id
 WHERE k.id=$1 AND k.node_id=$2`, checkpointID, node).Scan(&assigned)
	if err != nil {
		return zero, nodeRecord(err)
	}
	if !assigned.Valid {
		return zero, ErrConflict
	}
	if assigned.String != operation {
		return zero, ErrUnauthorized
	}
	e, err := lockedDamageRecovery(ctx, tx, leaf, operation)
	if err != nil {
		return zero, err
	}
	if !e.Recovery.FitsDamageJournal() || e.Recovery.Candidate.Fence.Command.Resume().Manifest.CheckpointID != checkpointID || e.Recovery.SHA256() != hash {
		return zero, ErrConflict
	}
	// lockedDamageRecovery already holds the fence row. A retry may
	// issue a fresh short grant but must retain the first authorization.
	var first sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT recovery_authorized_at FROM checkpoint_damage_fences
 WHERE recovery_operation_id=$1 AND recovery_sha256=$2 AND node_id=$3 AND machine_id=$4`, operation, hash, e.Machine.NodeID, e.Machine.MachineID).Scan(&first)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	now, err := damageGrantTime(ctx, tx, leaf, e)
	if err != nil {
		return zero, err
	}
	if first.Valid && (first.Time.Before(e.Recovery.Candidate.IssuedAt) || first.Time.After(now)) {
		return zero, ErrConflict
	}
	g, err := s.signer.SignDamageRecovery(hash, e.Machine.NodeID, e.Machine.NodeGeneration, operation, challenge, now, now.Add(executiongrant.CheckpointMaxLifetime))
	if err != nil {
		return zero, err
	}
	if !first.Valid {
		var recorded time.Time
		err = tx.QueryRowContext(ctx, `UPDATE checkpoint_damage_fences SET recovery_authorized_at=$3
 WHERE recovery_operation_id=$1 AND recovery_sha256=$2 AND recovery_authorized_at IS NULL
 RETURNING recovery_authorized_at`, operation, hash, now).Scan(&recorded)
		if errors.Is(err, sql.ErrNoRows) {
			return zero, ErrConflict
		}
		if err != nil {
			return zero, err
		}
		if !recorded.Equal(g.Payload.IssuedAt) {
			return zero, ErrConflict
		}
	}
	return confirmedResult(g, tx.Commit())
}

// Time-based eligibility may have expired while waiting for the operation
// lock. Recheck the certificate and current inventory before signing.
func damageGrantTime(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, e *damageRecoveryEnvelope) (time.Time, error) {
	var zero time.Time
	var err error
	if err = authenticate(ctx, tx, leaf, e.Machine.NodeID); err != nil {
		return zero, err
	}
	var now time.Time
	err = tx.QueryRowContext(ctx, `SELECT clock_timestamp() FROM nodes n JOIN node_inventory v ON n.id=v.id
 WHERE n.id=$1 AND n.reported_generation=$2 AND v.state='Ready' AND v.readiness_scope='linux_microvm'`, e.Machine.NodeID, e.Machine.NodeGeneration).Scan(&now)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrNoCapacity
	}
	if err != nil {
		return zero, err
	}
	now = now.UTC()
	if now.Before(e.Recovery.Candidate.IssuedAt) {
		return zero, ErrConflict
	}
	return now, nil
}

func lockedDamageRecovery(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, operation string) (*damageRecoveryEnvelope, error) {
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return nil, err
	}
	var op, project, actor, machine, fence, digest string
	var held int64
	var raw, desired []byte
	// Discover without taking locks ahead of the admission lock order.
	// The fence's recovery fields are write-once. Recheck its binding
	// and the mutable operation status under lock before returning.
	err = tx.QueryRowContext(ctx, `SELECT f.recovery_operation_id,f.project_id,f.recovery_requested_by,f.machine_id,f.operation_id,
 f.recovery_command,f.recovery_sha256,f.recovery_source_disk_mib,o.desired_state
 FROM checkpoint_damage_fences f JOIN operations o ON o.id=f.recovery_operation_id AND o.project_id=f.project_id
 WHERE f.node_id=$1 AND f.recovery_result IS NULL AND o.action='machine.checkpoint.damage-recover' AND o.status='pending'
 AND f.recovery_operation_id=$2`, node, operation).Scan(&op, &project, &actor, &machine, &fence, &raw, &digest, &held, &desired)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	var request damageRecoveryRequest
	var e damageRecoveryEnvelope
	if decodeStrictJSON(desired, &request) != nil || request.MachineID != machine || request.FenceOperationID != fence ||
		decodeStrictJSON(raw, &e) != nil || e.Machine.OperationID != op || e.Machine.NodeID != node || e.Machine.ReservedDiskMiB != held || e.Recovery.SHA256() != digest {
		return nil, ErrConflict
	}
	if err = authorizeDamageRequest(ctx, tx, actor, project, request); err != nil {
		return nil, err
	}
	if _, err = validateDamageCandidate(ctx, tx, project, request, &pendingDamageRecovery{leaf, e}); err != nil {
		return nil, err
	}
	if err = rebootUnfenced(ctx, tx, machine); err != nil {
		return nil, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(body)
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT request_sha256 FROM operations WHERE id=$1 AND project_id=$2 AND action='machine.checkpoint.damage-recover' AND status='pending' AND desired_state=$3::jsonb FOR UPDATE`, op, project, string(body)).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(stored, hash[:]) {
		return nil, ErrConflict
	}
	return &e, nil
}

// NextDamageStartup returns one authorized attempt whose result has
// not reached the control plane. Eligibility for new work is irrelevant.
func (s *Store) NextDamageStartup(ctx context.Context, leaf *x509.Certificate, after string) (*hostruntime.DamageStartupRef, error) {
	if after != "" && !commandID.MatchString(after) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	node, err := resolveNode(ctx, tx, leaf)
	if err != nil {
		return nil, err
	}
	if err = authenticate(ctx, tx, leaf, node); err != nil {
		return nil, err
	}
	var ref hostruntime.DamageStartupRef
	err = tx.QueryRowContext(ctx, `SELECT f.recovery_operation_id,f.recovery_sha256 FROM checkpoint_damage_fences f
 JOIN operations o ON o.id=f.recovery_operation_id AND o.project_id=f.project_id
 WHERE f.node_id=$1 AND f.recovery_authorized_at IS NOT NULL AND f.recovery_result IS NULL
 AND f.recovery_operation_id>$2 AND o.action='machine.checkpoint.damage-recover' AND o.status='pending'
 ORDER BY f.recovery_operation_id LIMIT 1`, node, after).Scan(&ref.OperationID, &ref.CommandSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	if !ref.Valid() {
		return nil, ErrConflict
	}
	return confirmedResult(&ref, tx.Commit())
}
