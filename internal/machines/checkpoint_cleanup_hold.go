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
	Samples      int        `json:"samples"`
	D5Persistent bool       `json:"d5_persistent,omitempty"`
}

// Read the hold independently of resume pagination. Never infer that an
// expired or missing reply releases storage.
func (s *Store) readCheckpointCleanupHold(ctx context.Context, tx *sql.Tx, machine string) (*CheckpointCleanupHold, error) {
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
	err := tx.QueryRowContext(ctx, `SELECT checkpoint_id,operation_id FROM checkpoint_cleanup_inspections
 WHERE machine_id=$1 ORDER BY sample_number LIMIT 1`, machine).Scan(&h.CheckpointID, &h.OperationID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints
 WHERE id=$1 AND machine_id=$2 AND cleanup_operation_id=$3
 AND source_operation_id=suspend_command #>> '{source,start_operation_id}'
 AND suspend_operation_id=suspend_command #>> '{source,suspend_operation_id}'`, h.CheckpointID, machine, h.OperationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	target, err := retainedCleanupDamageTarget(r)
	if err != nil || target.Cleanup.OperationID != h.OperationID || target.Cleanup.MachineID != machine || target.Cleanup.NodeID != r.NodeID {
		return nil, ErrConflict
	}
	history, err := cleanupInspectionHistory(ctx, tx, target)
	if err != nil {
		return nil, err
	}
	if history.count == 0 {
		return nil, ErrConflict
	}
	h.ExpiresAt = history.latest.ExpiresAt
	h.Samples = len(history.diagnoses)
	h.RecordedAt = history.recorded
	if h.RecordedAt == nil {
		h.State = "pending"
		if !history.now.Before(h.ExpiresAt) {
			h.State = "expired"
		}
		return &h, nil
	}
	d := history.diagnoses[h.Samples-1]
	h.Class, h.State = d.Class, "recorded"
	h.D5Persistent = checkpoint.DamageD5Persistent(history.diagnoses, s.checkpointDamagePolicy())
	if checkpoint.DamageJournalHold(d) {
		h.State = "journal_hold"
	}
	return &h, nil
}

type cleanupHistory struct {
	first     string
	count     int
	latest    hostruntime.CleanupInspection
	recorded  *time.Time
	now       time.Time
	diagnoses []checkpoint.DamageDiagnosis
}

// Read the complete chain, including any intervening change of errno or
// object. The caller holds the checkpoint lock or a repeatable snapshot.
func cleanupInspectionHistory(ctx context.Context, tx *sql.Tx, target hostruntime.CleanupDamageTarget) (cleanupHistory, error) {
	var h cleanupHistory
	c := target.Cleanup
	id := target.Suspended.Manifest.CheckpointID
	rows, err := tx.QueryContext(ctx, `SELECT checkpoint_id,machine_id,operation_id,sample_number,COALESCE(previous_challenge,''),challenge,inspection_sha256,issued_at,expires_at,diagnosis,recorded_at,clock_timestamp()
 FROM checkpoint_cleanup_inspections WHERE checkpoint_id=$1 OR machine_id=$2 OR operation_id=$3 ORDER BY sample_number LIMIT 65`, id, c.MachineID, c.OperationID)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var cp, machine, op, digest string
		var sample int
		var raw []byte
		var recorded *time.Time
		q := hostruntime.CleanupInspection{Target: target}
		if err = rows.Scan(&cp, &machine, &op, &sample, &q.PreviousChallenge, &q.Challenge, &digest, &q.IssuedAt, &q.ExpiresAt, &raw, &recorded, &h.now); err != nil {
			return h, err
		}
		q.IssuedAt, q.ExpiresAt = q.IssuedAt.UTC(), q.ExpiresAt.UTC()
		if sample != h.count+1 || sample > checkpointDamageDiagnosisLimit || cp != id || machine != c.MachineID || op != c.OperationID || q.PreviousChallenge != h.latest.Challenge || digest == "" || q.SHA256() != digest || h.now.Before(q.IssuedAt) {
			return h, ErrConflict
		}
		if h.count > 0 && (h.recorded == nil || h.diagnoses[h.count-1].Class != checkpoint.DamageD5 || q.IssuedAt.Sub(*h.recorded) < checkpoint.DefaultDamagePolicy().D5Spacing()) {
			return h, ErrConflict
		}
		if sample == 1 {
			h.first = q.Challenge
		}
		h.latest, h.count, h.recorded = q, sample, recorded
		if recorded == nil && raw == nil {
			continue
		}
		var d checkpoint.DamageDiagnosis
		if recorded == nil || json.Unmarshal(raw, &d) != nil || recorded.Before(d.ObservedAt) || !recorded.Before(q.ExpiresAt) || recorded.After(h.now) {
			return h, ErrConflict
		}
		if _, err = cleanupDiagnosisBytes(q, d); err != nil {
			return h, ErrConflict
		}
		*recorded = recorded.UTC()
		h.diagnoses = append(h.diagnoses, d)
	}
	if err = rows.Err(); err != nil {
		return h, err
	}
	if len(h.diagnoses) > 0 {
		canonical, err := json.Marshal(h.diagnoses)
		if err != nil {
			return h, err
		}
		var exact bool
		if err = tx.QueryRowContext(ctx, `SELECT jsonb_agg(diagnosis ORDER BY sample_number)=$2::jsonb FROM checkpoint_cleanup_inspections WHERE checkpoint_id=$1 AND diagnosis IS NOT NULL`, id, string(canonical)).Scan(&exact); err != nil {
			return h, err
		}
		if !exact {
			return h, ErrConflict
		}
	}
	return h, nil
}
