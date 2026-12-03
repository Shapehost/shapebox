package machines

import (
	"context"
	"database/sql"
)

// lockAdmissionNode takes the node row lock that Revoke takes and refuses a
// checkpoint admission for a revoked node with ErrConflict (CKP-104). Only a
// node receipt completes these operations, and a revoked node can deliver
// none, so an admitted operation would stay open, with its holds, forever.
// Under the lock a concurrent revoke either committed first (and is seen
// here) or waits for this admission to commit. Admissions replay before this
// check, so one admitted before a revoke still replays after it.
func lockAdmissionNode(ctx context.Context, tx *sql.Tx, node string) error {
	var revoked bool
	if e := tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&revoked); e != nil {
		return e
	}
	if revoked {
		return ErrConflict
	}
	return nil
}
