package operations

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// OPS-12 O3 has no default window. The caller must supply a validated
// retention period. Migration 0101 supplies the runtime-only age index.
func pruneRuntimeEvents(ctx context.Context, tx *sql.Tx, window time.Duration, limit int) (int64, error) {
	if window < time.Hour || window > 365*24*time.Hour || window%time.Second != 0 || limit < 1 || limit > 1000 {
		return 0, errors.New("invalid runtime event retention window or batch limit")
	}
	result, err := tx.ExecContext(ctx, pruneRuntimeSQL, int64(window/time.Second), limit)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// Keep the highest machine revision even if the clocks jumped backwards.
// Neither an operation transition nor a damage notice supersedes a runtime
// observation. Use one database timestamp for both the age and lease checks.
const pruneRuntimeSQL = `WITH candidates AS (
 SELECT r.id FROM outbox_events r
 WHERE r.event_type='machine.runtime_observed'
 AND r.created_at < statement_timestamp() - $1 * interval '1 second'
 AND (r.lease_until IS NULL OR r.lease_until <= statement_timestamp())
 AND EXISTS (SELECT FROM outbox_events n
   WHERE n.operation_id=r.operation_id AND n.event_type='machine.runtime_observed'
     AND n.operation_revision>r.operation_revision)
 ORDER BY r.created_at,r.id LIMIT $2 FOR UPDATE OF r SKIP LOCKED
)
DELETE FROM outbox_events e USING candidates c
WHERE e.id=c.id AND e.event_type='machine.runtime_observed'`

// PruneRuntimeEvents commits one bounded batch. Report a count only after
// commit succeeds. A caller can retry an uncertain commit in the next pass.
func (s Store) PruneRuntimeEvents(ctx context.Context, window time.Duration, limit int) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// A client timeout cannot guarantee that pgx's separate cancellation
	// connection reaches PostgreSQL. Bound the DELETE at the server too.
	// Use milliseconds as reported by pg_settings, never round down to the
	// disabling value zero, and retain a shorter operator timeout.
	if deadline, ok := ctx.Deadline(); ok {
		ms := time.Until(deadline).Milliseconds()
		if ms < 1 {
			return 0, context.DeadlineExceeded
		}
		var applied string
		err = tx.QueryRowContext(ctx, `SELECT pg_catalog.set_config('statement_timeout',
 LEAST($1::bigint,2147483647,NULLIF(setting::bigint,0))::text,true)
 FROM pg_catalog.pg_settings WHERE name='statement_timeout'`, ms).Scan(&applied)
		if err != nil {
			return 0, err
		}
	}
	n, err := pruneRuntimeEvents(ctx, tx, window, limit)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
