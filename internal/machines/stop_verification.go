package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// approveStopVerification is deliberately private with no dispatch path.
// Ordinary stop redelivery also supports completed stops and deletion, neither
// of which can request another verification. The original helper alone can
// consume the challenge. Re-signing it cannot replenish the attempt.
func (s *Store) approveStopVerification(ctx context.Context, leaf *x509.Certificate, r executiongrant.StopVerificationRequest) (executiongrant.StopVerificationApproval, error) {
	var zero executiongrant.StopVerificationApproval
	if !r.Valid() {
		return zero, ErrInvalid
	}
	if s.signer == nil {
		return zero, ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if err = authenticate(ctx, tx, leaf, r.NodeID); err != nil {
		return zero, err
	}
	c, err := loadCommand(ctx, tx, r.NodeID, r.OperationID)
	if err != nil {
		return zero, err
	}
	if c.Version > 4 || c.ColdOrigin != nil || c.NodeGeneration != r.NodeGenerationSHA256 || c.SHA256() != r.CommandSHA256 {
		return zero, ErrConflict
	}
	// Follow the lifecycle lock order. Never approve from a newer assignment
	// or after a stopped observation, terminal or reservation release.
	var pending bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM machines
 WHERE id=$1 AND node_id=$2 AND current_operation_id=$3 AND desired_state='stopped'
 AND observed_state='running' AND node_generation_sha256=$4 AND generation=$5
 AND assignment_id=$6 AND assignment_epoch=$7 FOR UPDATE`, c.MachineID, r.NodeID, r.OperationID,
		c.NodeGeneration, c.Generation, c.AssignmentID, c.Epoch).Scan(&pending)
	if err == nil {
		// Stop admits revision zero with the machine as its exact request.
		// The reservation's project is bound to the machine by a composite FK.
		raw := stopRequestBytes(c.MachineID)
		hash := sha256.Sum256(raw)
		err = tx.QueryRowContext(ctx, `SELECT true FROM machine_stops s JOIN operations o ON o.id=s.operation_id
 JOIN machine_reservations m ON m.machine_id=s.machine_id AND m.node_id=s.node_id
 WHERE s.machine_id=$1 AND s.node_id=$2 AND s.create_operation_id=$3 AND s.operation_id=$4
 AND s.command_sha256=$5 AND s.completed_at IS NULL AND o.action='machine.stop' AND o.status='pending'
 AND o.project_id=m.project_id AND o.revision=0 AND o.observed_state IS NULL
 AND o.desired_state=$6::jsonb AND o.request_sha256=$7
 AND m.released_at IS NULL AND m.compute_released_at IS NULL AND m.disk_released_at IS NULL
 AND m.vcpus=$8 AND m.memory_mib=$9 AND m.disk_mib=$10 FOR UPDATE OF o,s,m`,
			c.MachineID, r.NodeID, r.OperationID, r.StopOperationID, r.CommandSHA256,
			string(raw), hash[:], c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB).Scan(&pending)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if err = rebootUnfenced(ctx, tx, c.MachineID); err != nil {
		return zero, err
	}
	if err = checkpointCollectionPending(ctx, tx, c.MachineID); err != nil {
		return zero, err
	}
	a, err := s.signer.SignStopVerification(r, time.Now())
	if err != nil {
		return zero, err
	}
	return confirmedResult(a, tx.Commit())
}
