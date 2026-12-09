package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Typed states of a certificate recovery ticket at the moment it is cancelled.
// A consumed ticket is never cancelled (ErrRecoveryRedeemed).
const (
	// RecoveryTicketPending is an unexpired, unconsumed ticket: a live bearer
	// credential until this cancellation.
	RecoveryTicketPending = "pending"
	// RecoveryTicketExpired is a ticket past its expiry that was never
	// consumed. It was already unusable; the cancellation is for the record.
	RecoveryTicketExpired = "expired"
)

// ErrRecoveryRedeemed refuses the cancellation of a certificate recovery ticket
// that already issued its replacement certificate. Cancellation cannot undo a
// redemption: revoke the node instead.
var ErrRecoveryRedeemed = errors.New("certificate recovery ticket already redeemed")

// RecoveryCancellation is the non-secret audit record of one cancelled
// certificate recovery ticket. It never carries the token or its hash.
type RecoveryCancellation struct {
	RecoveryID  string `json:"recovery_id"`
	NodeID      string `json:"node_id"`
	Reason      string `json:"reason"`
	TicketState string `json:"ticket_state"`
	CancelledBy string `json:"cancelled_by"`
	// CancelledAt is the database time of the cancellation.
	CancelledAt time.Time `json:"cancelled_at"`
	// Replayed is true when the ticket was already cancelled with the same
	// reason; the original record is returned unchanged.
	Replayed bool `json:"replayed"`
}

// CancelCertificateRecovery permanently cancels an unconsumed expired-
// certificate recovery ticket of node (register INS-08). Any platform
// administrator may cancel any such ticket, like enrollment tickets.
//
// Refusals, in order: an invalid reason is ErrInvalid before any read. Then,
// after the administrator check, an unknown node, an unknown ticket, and a
// ticket of another node (foreign) are all ErrUnauthorized, with no write and
// before any state of the ticket is read, so the answer never tells them
// apart. A consumed ticket is ErrRecoveryRedeemed.
//
// The call is idempotent: repeating it with the same reason returns the
// original record with Replayed set; a different reason is ErrConflict.
// Cancellation locks the node row and then the ticket row, the order
// redemption uses, so exactly one of a racing cancel and redeem wins.
func (s *Store) CancelCertificateRecovery(ctx context.Context, actor, node, recovery, reason string) (RecoveryCancellation, error) {
	var out RecoveryCancellation
	if !ValidCancellationReason(reason) {
		return out, ErrInvalid
	}
	if !text(actor, 128) {
		return out, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return out, err
	}
	// A malformed identifier names no row: refused like an unknown one.
	if !text(node, 128) || !ticketIDPattern.MatchString(recovery) {
		return out, ErrUnauthorized
	}
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrUnauthorized
	}
	if err != nil {
		return out, err
	}
	var consumed, cancelled, expired bool
	err = tx.QueryRowContext(ctx, `SELECT consumed_at IS NOT NULL,cancelled_at IS NOT NULL,expires_at<=clock_timestamp() FROM node_certificate_recoveries WHERE id=$1 AND node_id=$2 FOR UPDATE`, recovery, node).Scan(&consumed, &cancelled, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrUnauthorized
	}
	if err != nil {
		return out, err
	}
	if consumed {
		return out, ErrRecoveryRedeemed
	}
	out.RecoveryID, out.NodeID = recovery, node
	if cancelled {
		err = tx.QueryRowContext(ctx, `SELECT reason,ticket_state,actor_user_id,created_at FROM node_certificate_recovery_cancellations WHERE recovery_id=$1`, recovery).Scan(&out.Reason, &out.TicketState, &out.CancelledBy, &out.CancelledAt)
		if err != nil {
			return RecoveryCancellation{}, err
		}
		if out.Reason != reason {
			return RecoveryCancellation{}, ErrConflict
		}
		out.Replayed = true
		return out, tx.Commit()
	}
	out.TicketState = RecoveryTicketPending
	if expired {
		out.TicketState = RecoveryTicketExpired
	}
	err = tx.QueryRowContext(ctx, `UPDATE node_certificate_recoveries SET cancelled_at=clock_timestamp() WHERE id=$1 AND node_id=$2 AND consumed_at IS NULL AND cancelled_at IS NULL RETURNING cancelled_at`, recovery, node).Scan(&out.CancelledAt)
	if err != nil {
		return RecoveryCancellation{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state,created_at) VALUES($1,$2,$3,$4,$5)`, recovery, actor, reason, out.TicketState, out.CancelledAt); err != nil {
		return RecoveryCancellation{}, err
	}
	out.Reason, out.CancelledBy = reason, actor
	// SEC-07: the first cancellation is recorded with its durable row; a
	// replay returned above and records nothing.
	if err = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "certificate.recovery.cancel", audit.OutcomeSucceeded).Target("", node).Reason(reason).With("recovery_id", recovery, "ticket_state", out.TicketState)); err != nil {
		return RecoveryCancellation{}, err
	}
	return out, nil
}
