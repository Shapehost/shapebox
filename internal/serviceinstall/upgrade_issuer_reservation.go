package serviceinstall

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// Independently retained review inputs, never selected from the history
// store or from the candidate being compared. The payload includes the
// issuer-assigned ID and times as well as the original request fields.
type upgradeReservedGrant struct {
	Next                      upgradeIssuerStatement
	AdminID, RequestKeySHA256 string
	Payload                   upgradeAuthorizationPayload
}

// An offline projection of a separately protected maintenance review.
// Cancel the comparison if that protection lapses. A matching projection
// cannot replace the issuer's transactional maintenance check.
type upgradeReservationWindow struct {
	GenerationSHA256, MaintenanceMode string
	UpgradeAllowed                    bool
	StoppedMachines                   int
	ObservedAt, ReviewUntil           time.Time
}

type upgradeReservationState uint8

const (
	upgradeReservationUnknown upgradeReservationState = iota
	upgradeReservationPending
	upgradeReservationCommitted
)

// compareReservation is read-only. It never calls the publisher's signer,
// reserve or commit functions and returns no candidate bytes. An expired
// grant can still be identified in committed history, never reauthorized.
func (p upgradeIssuerPublication) compareReservation(ctx context.Context, review upgradeReservedGrant, envelope string, window upgradeReservationWindow, clock func() time.Time) (upgradeReservationState, error) {
	if upgradeReviewExpired(ctx) || clock == nil || p.history == nil || p.checkpoint == nil ||
		p.prior.Count < 0 || p.prior.Count >= 1024 || review.Next.Count != p.prior.Count+1 ||
		!p.scoped(review.Next) || !validHash(p.prior.Head) || !validHash(review.Next.Head) ||
		!upgradeID.MatchString(review.AdminID) || !validHash(review.RequestKeySHA256) || len(envelope) > 16<<10 {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := clock().UTC()
	var signed upgradeAuthorization
	if upgradeReviewExpired(ctx) || !canonicalUpgradeRecord(envelope, &signed) || signed.Payload != review.Payload ||
		start.Before(signed.Payload.IssuedAt) {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	row, err := json.Marshal(upgradeIssuerEntry{review.Next.Count, p.prior.Head, review.AdminID, review.RequestKeySHA256, json.RawMessage(envelope)})
	if err != nil || len(row) > 16<<10 || hash(row) != review.Next.Head || p.retained(ctx) != review.Next {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}

	// Check the full signed prefix and the proposed extension, even if
	// the reservation landed before the first history row was committed.
	head, rows, err := p.history(ctx)
	if err != nil || !p.verify(ctx, head, rows) {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	var state upgradeReservationState
	switch head {
	case p.prior:
		if !p.verify(ctx, review.Next, append(slices.Clip(rows), string(row))) {
			return upgradeReservationUnknown, ErrRecoveryRequired
		}
		state = upgradeReservationPending
	case review.Next:
		if rows[len(rows)-1] != string(row) {
			return upgradeReservationUnknown, ErrRecoveryRequired
		}
		state = upgradeReservationCommitted
	default:
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	if p.committed(ctx) != head || p.retained(ctx) != review.Next {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	end := clock().UTC()
	if end.Before(start) || upgradeReviewExpired(ctx) {
		return upgradeReservationUnknown, ErrRecoveryRequired
	}
	if state == upgradeReservationPending {
		a := review.Payload
		if window.GenerationSHA256 != a.GenerationSHA256 || window.MaintenanceMode != a.MaintenanceMode ||
			window.UpgradeAllowed != a.UpgradeAllowed || window.StoppedMachines != a.StoppedMachines ||
			window.ObservedAt.Before(a.IssuedAt) || window.ObservedAt.After(start) ||
			!end.Before(window.ReviewUntil) || !end.Before(a.ExpiresAt) {
			return upgradeReservationUnknown, ErrRecoveryRequired
		}
	}
	return state, nil
}
