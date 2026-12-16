//go:build integration

package previeworigin

import (
	"context"
	"database/sql"
	"errors"
	"math"
)

// The disposable schema has one current row per installation and project.
// All changes of scope or state must serialize on this same row. The
// independently supplied scope never selects a historical generation.
func consumeCustomerChallenge(ctx context.Context, db *sql.DB, dashboard string, current customerControlScope, answer customerTXTObservation) (customerControlReceipt, error) {
	var zero customerControlReceipt
	if db == nil || current.generation > math.MaxInt64 {
		return zero, ErrInvalid
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	var issued, expires, now int64
	var hash []byte
	err = tx.QueryRowContext(ctx, `SELECT issued_at,expires_at,challenge_hash FROM preview_customer_challenges
		WHERE installation=$1 AND project=$2 AND binding=$3 AND generation=$4 AND origin=$5
		AND state='pending' AND observed_at IS NULL AND verified_at IS NULL AND receipt_digest IS NULL
		FOR UPDATE`, current.installation[:], current.base.project, current.binding, int64(current.generation), current.base.origin).Scan(&issued, &expires, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrInvalid
	}
	if err != nil {
		return zero, err
	}
	name, err := customerControlName(dashboard, current, issued, expires)
	if err != nil || len(hash) != 32 {
		return zero, ErrInvalid
	}

	// Read wall time after the lock wait. A transaction timestamp could
	// predate the wait and accept an expired challenge.
	if err = tx.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&now); err != nil {
		return zero, err
	}
	receipt, err := compareCustomerControl(name, current, issued, expires, [32]byte(hash), answer, now)
	if err != nil {
		return zero, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE preview_customer_challenges
		SET state='verified',observed_at=$1,verified_at=$2,receipt_digest=$3
		WHERE installation=$4 AND project=$5 AND binding=$6 AND generation=$7 AND origin=$8
		AND state='pending' AND challenge_hash=$9 AND issued_at=$10 AND expires_at=$11
		AND extract(epoch FROM clock_timestamp()) >= $2::bigint AND extract(epoch FROM clock_timestamp()) < expires_at`,
		receipt.observedAt, receipt.verifiedAt, receipt.digest[:], current.installation[:], current.base.project, current.binding, int64(current.generation), current.base.origin, hash, issued, expires)
	if err != nil {
		return zero, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, ErrInvalid
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return receipt, nil
}
