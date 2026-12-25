package machines

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"sync"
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

// One source belongs to one operator-managed binding. Always replace the
// publication, even when reloading identical values. A reader retaining the
// old pointer cannot mistake a withdrawal and reinstall for continuity.
type customerReviewSource struct {
	mu     sync.RWMutex
	active *customerAuthoritySet
	// File-backed sources recheck their pinned input under the same lock
	// before lookup, after observation and before committing the proof.
	intact func() bool
}

type customerDNSReview struct {
	source *customerReviewSource
	set    *customerAuthoritySet
}

func (r *customerReviewSource) publish(set customerAuthoritySet) customerDNSReview {
	set.servers = slices.Clone(set.servers)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = &set
	return customerDNSReview{r, &set}
}

func (r *customerReviewSource) withdraw() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = nil
}

// Fail closed rather than queue behind an operator update. A successful
// caller must release the read lock, including on commit failure.
func (r customerDNSReview) acquire() bool {
	if r.source == nil || r.set == nil || !r.source.mu.TryRLock() {
		return false
	}
	if r.source.active != r.set || (r.source.intact != nil && !r.source.intact()) {
		r.release()
		return false
	}
	return true
}

func (r customerDNSReview) release() { r.source.mu.RUnlock() }

func (r customerDNSReview) current() bool {
	if !r.acquire() {
		return false
	}
	r.release()
	return true
}

func (s *Store) checkCustomerDNS(ctx context.Context, p auth.Principal, dashboard, shared string, review customerDNSReview) (customerProofRecord, error) {
	return s.observeReviewedCustomerProof(ctx, p, dashboard, shared, review, previeworigin.ReadCustomerTXT)
}

// Verify authority on both sides of the network wait. The read callback
// receives the stored canonical origin and a copy of the reviewed addresses. Neither the session row nor
// the project's advisory lock should be held while the resolver is busy.
func (s *Store) observeReviewedCustomerProof(ctx context.Context, p auth.Principal, dashboard, shared string, review customerDNSReview, read func(context.Context, string, []netip.Addr) (string, error)) (customerProofRecord, error) {
	var zero customerProofRecord
	if read == nil || !review.current() {
		return zero, ErrInvalid
	}
	set := review.set
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a, err := lockCustomerProof(ctx, tx, p, set.installation, dashboard, shared, set.project, set.binding, set.assignment)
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
	if set.origin != a.scope.Origin || !review.current() {
		return zero, ErrConflict
	}
	value, err := read(lookup, a.scope.Origin, slices.Clone(set.servers))
	if err != nil || lookup.Err() != nil || !review.current() {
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
	return s.verifyReviewedCustomerProof(ctx, p, dashboard, shared, review, answer)
}
