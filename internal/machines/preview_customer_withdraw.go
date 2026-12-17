package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// Withdraw proof authority for the latest reservation without releasing its
// names. An administrator must still be able to withdraw when the assignment
// has expired or changed, so this path does not require the old configuration.
func (s *Store) withdrawCustomerPreview(ctx context.Context, p auth.Principal, installation [32]byte, project string, b customerReservation, reason string) error {
	switch reason {
	case "revoked", "proof_expired", "delegation_changed", "ownership_lost", "invalid_tls":
	default:
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !text(p.User.ID, 128) || !text(p.SessionID, 128) {
		return ErrUnauthorized
	}
	if err := admin(ctx, tx, p.User.ID); err != nil {
		return err
	}
	until, err := lockCustomerReview(ctx, tx, p, installation, project, b)
	if err != nil {
		return err
	}
	var checked time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&checked); err != nil {
		return err
	}
	if !checked.Before(until) {
		return ErrUnauthorized
	}
	var binding string
	err = tx.QueryRowContext(ctx, `INSERT INTO preview_customer_withdrawals(binding_id,actor_id,reason)
 SELECT binding_id,$5,$6 FROM preview_customer_reservations
 WHERE project_id=$1 AND installation=$2 AND binding_id=$3 AND generation=$4
 AND generation=(SELECT max(generation) FROM preview_customer_reservations WHERE project_id=$1)
 ON CONFLICT (binding_id) DO NOTHING RETURNING binding_id`,
		project, installation[:], b.BindingID, b.Generation, p.User.ID, reason).Scan(&binding)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	event := audit.Admin(p.User.ID, "preview.customer.withdraw", audit.OutcomeSucceeded).
		Authn(audit.AuthnSession, p.SessionID).Target(project, binding).Reason(reason).
		With("generation", b.Generation).WithCommitWindow(checked, until)
	if err = audit.RecordAndCommit(ctx, tx, event); errors.Is(err, audit.ErrCommitWindow) {
		return ErrUnauthorized
	}
	return err
}
