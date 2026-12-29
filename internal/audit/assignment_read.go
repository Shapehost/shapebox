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
	t := tablesIn(schema)
	durable, err := durableAuditTables(ctx, tx, t)
	if err != nil {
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
	if err := tx.QueryRowContext(ctx, `SELECT seq,row_hash FROM ONLY `+t.head).Scan(&count, &tip); err != nil {
		return nil, err
	}
	if assignmentReadExpired(ctx) || count < retained || count > MaxAssignmentRows || len(tip) != 32 {
		return nil, errAssignmentHistory
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM ONLY `+t.events+` ORDER BY seq LIMIT $1`, count+1)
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

// CheckAssignmentTip compares an independently witnessed successor with
// the issuer's inventory snapshot. Unlike ReadAssignmentRows this returns
// no history and cannot establish the chain or supply a witness.
func CheckAssignmentTip(ctx context.Context, tx *sql.Tx, expectedSchema string, seq int64, hash [32]byte) error {
	if ctx == nil || tx == nil || expectedSchema == "" || assignmentReadExpired(ctx) || seq < 1 || seq > MaxAssignmentRows || hash == [32]byte{} {
		return errAssignmentHistory
	}
	schema, err := sessionSchema(ctx, tx)
	if err != nil {
		return err
	}
	if schema != expectedSchema {
		return ErrSchema
	}
	t := tablesIn(schema)
	durable, err := durableAuditTables(ctx, tx, t)
	if err != nil {
		return err
	}
	if !durable {
		return ErrSchema
	}
	var matches bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('transaction_read_only')='on'
 AND pg_catalog.current_setting('transaction_isolation')='repeatable read'
 AND (SELECT pg_catalog.count(*)=1 AND pg_catalog.bool_and(seq=$1 AND row_hash=$2) FROM ONLY `+t.head+`)
 AND (SELECT pg_catalog.count(*)=1 AND pg_catalog.bool_and(seq=$1 AND row_hash=$2) FROM ONLY `+t.events+` WHERE seq >= $1)`, seq, hash[:]).Scan(&matches); err != nil {
		return err
	}
	if !matches || assignmentReadExpired(ctx) {
		return errAssignmentHistory
	}
	return nil
}
