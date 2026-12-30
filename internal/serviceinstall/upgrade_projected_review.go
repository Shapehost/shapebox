package serviceinstall

import (
	"context"
	"encoding/json"
	"time"
)

// verifyProjectedNext joins the operator review to the existing journal
// review. Supply independent pins for the journal bytes and the operator
// plan_sha256. Rebuilding the sealed document verifies its embedded
// digest and exact encoding. This issues no grant or receipt.
func (w upgradeIssuerWitness) verifyProjectedNext(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, next upgradeProposal, pin upgradeReleasePin, ack upgradeAcknowledgements, reviewedJournal, reviewedDocument string) (upgradeIssuerHead, error) {
	var zero upgradeIssuerHead
	var doc upgradeReviewProjection
	var journal upgradeJournalPlan
	if upgradeReviewExpired(ctx) || next.Clock == nil || len(next.Review) > maxUpgradeReview || len(next.Plan) > maxJSON ||
		hash([]byte(next.Plan)) != reviewedJournal ||
		decode([]byte(next.Review), &doc) != nil || doc.Digest != reviewedDocument || doc.CreatedAt.IsZero() || !canonicalUpgradeRecord(next.Plan, &journal) {
		return zero, ErrRecoveryRequired
	}
	grant, err := json.Marshal(journal.Authorization)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	// Reproduce creation-time bytes from the verified release and original
	// evidence. Only a fresh clock and both witness checks can validate them
	// for the present. The first real clock read happens inside verifyNext
	// after it has copied the caller's mutable keys and history.
	rebuilt, err := w.buildUpgradeProjection(ctx, s, pin, string(grant), next.Observation, ack, nil, doc.CreatedAt)
	if err != nil || rebuilt.Plan != next.Plan || rebuilt.Review != next.Review {
		return zero, ErrRecoveryRequired
	}
	now := next.Clock
	next.Clock = func() time.Time {
		t := now().Round(0)
		if t.Before(doc.CreatedAt) {
			return time.Time{}
		}
		return t
	}
	next.Review = "" // Only the journal remains to be verified.
	if upgradeReviewExpired(ctx) || !next.matchesReview(reviewedJournal) {
		return zero, ErrRecoveryRequired
	}
	return w.review(ctx, s, scan, prior, rows, &next, time.Time{})
}
