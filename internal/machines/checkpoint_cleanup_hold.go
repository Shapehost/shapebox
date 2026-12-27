package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CheckpointCleanupHold is admin-only. No state in this report permits
// another cleanup attempt or proves that a disk can be recovered.
type CheckpointCleanupHold struct {
	CheckpointID string     `json:"checkpoint_id"`
	OperationID  string     `json:"operation_id"`
	State        string     `json:"state"`
	ExpiresAt    time.Time  `json:"expires_at"`
	RecordedAt   *time.Time `json:"recorded_at,omitempty"`
	Class        string     `json:"class,omitempty"`
}

// Read the hold independently of resume pagination. Never infer that an
// expired or missing reply releases storage.
func readCheckpointCleanupHold(ctx context.Context, tx *sql.Tx, machine string) (*CheckpointCleanupHold, error) {
	// Denial matches any one identity. A mismatched row must not appear
	// to be an absent hold on the checkpoint's actual machine.
	var mismatch bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM machine_checkpoints c JOIN checkpoint_cleanup_inspections i
 ON i.checkpoint_id=c.id OR i.operation_id=c.cleanup_operation_id
 WHERE c.machine_id=$1 AND i.machine_id<>c.machine_id)`, machine).Scan(&mismatch); err != nil {
		return nil, err
	}
	if mismatch {
		return nil, ErrConflict
	}
	var h CheckpointCleanupHold
	var q hostruntime.CleanupInspection
	var digest string
	var raw []byte
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_id,operation_id,challenge,inspection_sha256,
 issued_at,expires_at,diagnosis,recorded_at,clock_timestamp()
 FROM checkpoint_cleanup_inspections WHERE machine_id=$1`, machine).Scan(
		&h.CheckpointID, &h.OperationID, &q.Challenge, &digest, &q.IssuedAt, &q.ExpiresAt, &raw, &h.RecordedAt, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints
 WHERE id=$1 AND machine_id=$2 AND cleanup_operation_id=$3`, h.CheckpointID, machine, h.OperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if r.CleanupCommand == nil || r.SuspendReceipt == nil || r.CleanupCommand.OperationID != h.OperationID ||
		r.CleanupCommand.MachineID != machine || r.CleanupCommand.NodeID != r.NodeID || r.SuspendReceipt.Manifest.CheckpointID != h.CheckpointID {
		return nil, ErrConflict
	}
	q.Target = hostruntime.CleanupDamageTarget{Cleanup: *r.CleanupCommand, Suspended: *r.SuspendReceipt}
	q.IssuedAt, q.ExpiresAt = q.IssuedAt.UTC(), q.ExpiresAt.UTC()
	if digest == "" || q.SHA256() != digest || now.Before(q.IssuedAt) {
		return nil, ErrConflict
	}
	h.ExpiresAt = q.ExpiresAt
	if h.RecordedAt == nil && raw == nil {
		h.State = "pending"
		if !now.Before(q.ExpiresAt) {
			h.State = "expired"
		}
		return &h, nil
	}
	var d checkpoint.DamageDiagnosis
	if h.RecordedAt == nil || json.Unmarshal(raw, &d) != nil || h.RecordedAt.Before(d.ObservedAt) ||
		!h.RecordedAt.Before(q.ExpiresAt) || h.RecordedAt.After(now) {
		return nil, ErrConflict
	}
	canonical, err := cleanupDiagnosisBytes(q, d)
	if err != nil {
		return nil, ErrConflict
	}
	var exact bool
	if err := tx.QueryRowContext(ctx, `SELECT $1::jsonb=$2::jsonb`, string(raw), string(canonical)).Scan(&exact); err != nil {
		return nil, err
	}
	if !exact {
		return nil, ErrConflict
	}
	*h.RecordedAt = h.RecordedAt.UTC()
	h.Class, h.State = d.Class, "recorded"
	if checkpoint.DamageJournalHold(d) {
		h.State = "journal_hold"
	}
	return &h, nil
}
