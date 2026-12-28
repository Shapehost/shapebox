package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type damageStartupTarget struct {
	project, op, digest string
}

// Selection grants no authority. Consume the single row before taking a
// connection for the independent, locked application transaction.
func nextDamageStartup(ctx context.Context, q rowQuerier, after string) (damageStartupTarget, error) {
	if after != "" && !commandID.MatchString(after) {
		return damageStartupTarget{}, ErrInvalid
	}
	var target damageStartupTarget
	err := q.QueryRowContext(ctx, `SELECT f.project_id,f.recovery_operation_id,f.recovery_sha256
 FROM checkpoint_damage_fences f JOIN operations o ON o.id=f.recovery_operation_id AND o.project_id=f.project_id
 WHERE f.recovery_result IS NOT NULL AND o.action='machine.checkpoint.damage-recover' AND o.status='pending'
 AND f.recovery_operation_id>$1 ORDER BY f.recovery_operation_id LIMIT 1`, after).Scan(&target.project, &target.op, &target.digest)
	if errors.Is(err, sql.ErrNoRows) {
		return damageStartupTarget{}, nil
	}
	if err != nil {
		return damageStartupTarget{}, err
	}
	if !commandID.MatchString(target.op) {
		return damageStartupTarget{}, ErrConflict
	}
	return target, nil
}

// reconcileNextDamageStartup returns a cursor, never a receipt. Keep the
// cursor after a read error, wrap on exhaustion and advance even on a held
// owner or uncertain commit. Pending owners are revisited on the next pass.
func (s *Store) reconcileNextDamageStartup(ctx context.Context, after string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	target, err := nextDamageStartup(ctx, s.db, after)
	if err != nil {
		return after, err
	}
	if target.op == "" {
		return "", nil
	}
	if !text(target.project, 128) || !commandHash.MatchString(target.digest) {
		return target.op, ErrConflict
	}
	_, err = s.reconcileDamageStartup(ctx, target.project, target.op, target.digest)
	return target.op, err
}
