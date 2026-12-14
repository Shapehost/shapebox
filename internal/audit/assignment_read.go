package audit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"
)

// MaxAssignmentRows bounds offline comparisons to a complete chain. A longer
// installation needs a separate streaming review, never a truncated prefix.
const MaxAssignmentRows = 16384

var errAssignmentHistory = errors.New("audit: incomplete assignment history")

// A context timer can still be queued after the caller's deadline.
func assignmentReadExpired(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(deadline)
}

// ReadAssignmentRows reads the entire chain in the caller's read-only
// repeatable snapshot. The caller authorizes cross-project access, pins
// the installation schema and a previously retained point, and must
// independently authenticate the current tip outside
// the transaction before using any result. The database head is not a pin.
func ReadAssignmentRows(ctx context.Context, tx *sql.Tx, expectedSchema string, retained int64, digest [32]byte) ([]Row, error) {
	if ctx == nil || tx == nil || expectedSchema == "" || assignmentReadExpired(ctx) || retained < 1 || retained > MaxAssignmentRows || digest == [32]byte{} {
		return nil, errAssignmentHistory
	}
	var safe bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('transaction_read_only')='on'
 AND pg_catalog.current_setting('transaction_isolation')='repeatable read'`).Scan(&safe); err != nil {
		return nil, err
	}
	if !safe || assignmentReadExpired(ctx) {
		return nil, errAssignmentHistory
	}
	schema, err := sessionSchema(ctx, tx)
	if err != nil {
		return nil, err
	}
	if schema != expectedSchema || assignmentReadExpired(ctx) {
		return nil, errAssignmentHistory
	}
	// PostgreSQL raises an error instead of silently filtering any rows.
	if _, err := tx.ExecContext(ctx, "SET LOCAL row_security = off"); err != nil {
		return nil, err
	}
	t := tablesIn(schema)
	var durable bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*)=2
 FROM pg_catalog.pg_class WHERE oid IN (pg_catalog.to_regclass($1),pg_catalog.to_regclass($2))
 AND relkind='r' AND relpersistence='p'`, t.events, t.head).Scan(&durable); err != nil {
		return nil, err
	}
	if !durable || assignmentReadExpired(ctx) {
		return nil, errAssignmentHistory
	}
	var writer bool
	if err := tx.QueryRowContext(ctx, verifierWriterQuery, t.events, t.head).Scan(&writer); err != nil {
		return nil, err
	}
	if writer {
		return nil, ErrWriterRole
	}
	if assignmentReadExpired(ctx) {
		return nil, errAssignmentHistory
	}
	var count int64
	var tip []byte
	if err := tx.QueryRowContext(ctx, `SELECT seq,row_hash FROM `+t.head).Scan(&count, &tip); err != nil {
		return nil, err
	}
	if assignmentReadExpired(ctx) || count < retained || count > MaxAssignmentRows || len(tip) != 32 {
		return nil, errAssignmentHistory
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM `+t.events+` ORDER BY seq LIMIT $1`, count+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	v := NewVerifier(1)
	history := make([]Row, 0, count)
	for rows.Next() {
		if assignmentReadExpired(ctx) {
			return nil, errAssignmentHistory
		}
		row, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		v.Add(row)
		if v.Failed() || row.Seq > count || row.Seq == retained && !bytes.Equal(row.RowHash, digest[:]) {
			return nil, errAssignmentHistory
		}
		history = append(history, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if v.Finish(count, tip).Failure != nil || assignmentReadExpired(ctx) {
		return nil, errAssignmentHistory
	}
	return history, nil
}
