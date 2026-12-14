package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Ticket cancellation reasons. The set is closed; the reason is the only
// operator-supplied field of the audit record.
const (
	CancelIssuanceReplyLost = "issuance_reply_lost"
	CancelWithdrawn         = "withdrawn"
	CancelCompromised       = "compromised"
)

var ticketIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidCancellationReason reports whether reason is one of the typed reasons.
func ValidCancellationReason(reason string) bool {
	switch reason {
	case CancelIssuanceReplyLost, CancelWithdrawn, CancelCompromised:
		return true
	}
	return false
}

// TicketCancellation is the non-secret audit record of one cancelled ticket. It
// never carries the token or its hash.
type TicketCancellation struct {
	TicketID       string    `json:"ticket_id"`
	Pool           string    `json:"pool"`
	ReservedNodeID string    `json:"reserved_node_id,omitempty"`
	Reason         string    `json:"reason"`
	CancelledBy    string    `json:"cancelled_by"`
	CancelledAt    time.Time `json:"cancelled_at"`
	// Replayed is true when the ticket was already cancelled with the same
	// reason; the original record is returned unchanged.
	Replayed bool `json:"replayed"`
}

// CancelTicket permanently cancels an unredeemed enrollment ticket. Any platform
// administrator may cancel any ticket. The call is idempotent: repeating it with
// the same reason returns the original record; a different reason conflicts. A
// redeemed ticket conflicts (revoke the node instead). An unknown ticket is
// unavailable. Cancellation and redemption lock the same ticket row, so exactly
// one of them wins.
func (s *Store) CancelTicket(ctx context.Context, actor, ticketID, reason string) (TicketCancellation, error) {
	var out TicketCancellation
	if !text(actor, 128) || !ticketIDPattern.MatchString(ticketID) || !ValidCancellationReason(reason) {
		return out, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return out, err
	}
	var consumed, cancelled bool
	err = tx.QueryRowContext(ctx, `SELECT pool,COALESCE(reserved_node_id,''),consumed_at IS NOT NULL,cancelled_at IS NOT NULL FROM enrollment_tickets WHERE id=$1 FOR UPDATE`, ticketID).Scan(&out.Pool, &out.ReservedNodeID, &consumed, &cancelled)
	if errors.Is(err, sql.ErrNoRows) {
		return TicketCancellation{}, ErrUnavailable
	}
	if err != nil {
		return TicketCancellation{}, err
	}
	if consumed {
		return TicketCancellation{}, ErrConflict
	}
	out.TicketID = ticketID
	if cancelled {
		err = tx.QueryRowContext(ctx, `SELECT reason,actor_user_id,created_at FROM enrollment_ticket_cancellations WHERE ticket_id=$1`, ticketID).Scan(&out.Reason, &out.CancelledBy, &out.CancelledAt)
		if err != nil {
			return TicketCancellation{}, err
		}
		if out.Reason != reason {
			return TicketCancellation{}, ErrConflict
		}
		out.Replayed = true
		return out, tx.Commit()
	}
	return commitTicketCancellation(ctx, tx, actor, reason, out)
}

// commitTicketCancellation is shared by ordinary cancellation and the
// issuer's bound reconciliation. The caller holds the unconsumed ticket row.
func commitTicketCancellation(ctx context.Context, tx *sql.Tx, actor, reason string, out TicketCancellation) (TicketCancellation, error) {
	ticketID := out.TicketID
	err := tx.QueryRowContext(ctx, `UPDATE enrollment_tickets SET cancelled_at=clock_timestamp() WHERE id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL RETURNING cancelled_at`, ticketID).Scan(&out.CancelledAt)
	if err != nil {
		return TicketCancellation{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO enrollment_ticket_cancellations(ticket_id,actor_user_id,reason,created_at) VALUES($1,$2,$3,$4)`, ticketID, actor, reason, out.CancelledAt); err != nil {
		return TicketCancellation{}, err
	}
	out.Reason, out.CancelledBy = reason, actor
	if err = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "enrollment.ticket.cancel", audit.OutcomeSucceeded).Target("", ticketID).Reason(reason)); err != nil {
		return TicketCancellation{}, err
	}
	return out, nil
}
