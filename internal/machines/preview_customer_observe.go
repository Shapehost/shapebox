package machines

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Only independently reviewed operator configuration can supply the
// authoritative server addresses. They must never come from the project,
// a guest, or a referral in the answer.
type customerAuthoritySet struct {
	installation [32]byte
	project      string
	binding      customerReservation
	assignment   customerPreviewAssignment
	origin       string
	servers      []netip.Addr
}

func (s *Store) checkCustomerDNS(ctx context.Context, p auth.Principal, dashboard, shared string, set customerAuthoritySet) ([32]byte, error) {
	return s.observeCustomerProof(ctx, p, set.installation, dashboard, shared, set.project, set.binding, set.assignment, func(ctx context.Context, origin string) (string, error) {
		if set.origin != origin {
			return "", ErrConflict
		}
		return previeworigin.ReadCustomerTXT(ctx, origin, set.servers)
	})
}

// Verify authority on both sides of the network wait. The read callback
// receives only the stored canonical origin. Neither the session row nor
// the project's advisory lock should be held while the resolver is busy.
func (s *Store) observeCustomerProof(ctx context.Context, p auth.Principal, installation [32]byte, dashboard, shared, project string, b customerReservation, assignment customerPreviewAssignment, read func(context.Context, string) (string, error)) ([32]byte, error) {
	var zero [32]byte
	if read == nil {
		return zero, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a, err := lockCustomerProof(ctx, tx, p, installation, dashboard, shared, project, b, assignment)
	if err != nil {
		return zero, err
	}
	pending, err := a.pending(ctx, tx)
	if err != nil {
		return zero, err
	}
	if err = tx.Rollback(); err != nil {
		return zero, err
	}

	// A wait on the challenge table can outlast the authorization.
	// Recheck the clock after releasing the transaction and charge the
	// clock query's round trip to the remaining lookup budget.
	start := time.Now()
	var before time.Time
	if err = s.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&before); err != nil {
		return zero, err
	}
	if before.Before(a.checked) {
		return zero, ErrConflict
	}
	remaining := a.authorityEnd.Sub(before)
	if ttl := time.Unix(pending.expires, 0).Sub(before); ttl < remaining {
		remaining = ttl
	}
	if remaining <= time.Since(start) {
		return zero, ErrConflict
	}
	lookup, cancel := context.WithDeadline(ctx, start.Add(remaining))
	defer cancel()
	value, err := read(lookup, a.scope.Origin)
	if err != nil || lookup.Err() != nil {
		return zero, ErrConflict
	}

	// Stamp receipt of the complete answer with the same clock used for
	// issuance and commit. Reject a clock regression across the lookup.
	var observed time.Time
	if err = s.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&observed); err != nil {
		return zero, err
	}
	if observed.Before(before) || !observed.Before(a.authorityEnd) || observed.Unix() >= pending.expires {
		return zero, ErrConflict
	}
	name, err := previeworigin.CustomerTXTName(a.scope.Origin)
	if err != nil {
		return zero, ErrInvalid
	}
	answer := previeworigin.TXTObservation{Name: name, Values: []string{value}, Authoritative: true, ObservedAt: observed.Unix()}
	return s.verifyCustomerProof(ctx, p, installation, dashboard, shared, project, b, assignment, answer)
}
