package machines

import (
	"context"
	"encoding/json"
	"time"
)

// RefreshCheckpointDiscovery rotates only an expired, still-uncommitted helper
// challenge. It never changes the checkpoint/source identity or releases holds.
func (s *Store) RefreshCheckpointDiscovery(ctx context.Context, actor, project, checkpointID, expectedHash string) (CheckpointOperation, bool, error) {
	var empty CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) || !commandHash.MatchString(expectedHash) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	var machine string
	if e = tx.QueryRowContext(ctx, `SELECT machine_id FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project).Scan(&machine); e != nil {
		return empty, false, ErrUnauthorized
	}
	var pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	// Match normal admission lock order before locking the checkpoint row.
	if _, e = execRuntimeDesired(ctx, tx, project, machine, "", "suspended"); e != nil {
		return empty, false, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 FOR UPDATE`, checkpointID))
	if e != nil {
		return empty, false, e
	}
	if r.State != "discovering" || r.SuspendCommand != nil || r.Discovery.SHA256() != expectedHash {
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
	if now.Before(r.Discovery.ExpiresAt) {
		return confirmedRelease(r, true, tx.Commit())
	}
	challenge, e := id()
	if e != nil {
		return empty, false, e
	}
	r.Discovery.ChallengeID = challenge
	r.Discovery.IssuedAt = now
	r.Discovery.ExpiresAt = now.Add(time.Minute)
	if !r.Discovery.Valid() {
		return empty, false, ErrConflict
	}
	raw, _ := json.Marshal(r.Discovery)
	if _, e = tx.ExecContext(ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, r.ID, string(raw), r.Discovery.ExpiresAt); e != nil {
		return empty, false, e
	}
	return confirmedRelease(r, false, tx.Commit())
}

// GetCheckpoint lets an authorized caller reconcile an ambiguous refresh reply
// without issuing another challenge or changing any reservation.
func (s *Store) GetCheckpoint(ctx context.Context, actor, project, checkpointID string) (_ CheckpointOperation, err error) {
	defer unknownIsUnauthorized(&err)
	var empty CheckpointOperation
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(checkpointID) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	r, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND project_id=$2`, checkpointID, project))
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return r.TenantView(), nil
}
