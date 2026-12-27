//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The plan and workspace digests model a separate locked reviewer. Bind
// them to the delivered signature and witnessed successor, then challenge
// the plan without the original authenticated request.
func checkHTTPSPairedPlan(t *testing.T, owner, pool *sql.DB, authority teardownAssignmentAuthority, source teardownReviewSource, nonces map[[32]byte]bool, response pairedRevalidation) {
	t.Helper()
	ctx := t.Context()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	install := response.pins.Scope.Installation
	plan := teardownproof.PairedPlan{
		Plan: sha256.Sum256([]byte("reviewed plan")), Request: sha256.Sum256([]byte("workspace request")), Graph: sha256.Sum256([]byte("workspace graph")),
		Signature: sha256.Sum256(response.candidate.inventory.Signature), ResponseKey: [32]byte(public),
		PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
	}
	pin, err := response.expected.PlanCommitment(plan)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [32]byte{42}
	review, err := response.expected.PlanMessage(plan, nonce)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := response.expected.Message(nonce)
	if err != nil {
		t.Fatal(err)
	}
	other, err := response.expected.PlanMessage(plan, [32]byte{43})
	if err != nil {
		t.Fatal(err)
	}
	// The snapshot fixture has a delivery certificate but no independent
	// enrollment pin and client review. Neither qualified purpose can
	// fall back to the ordinary paired plan response.
	for i := range 2 {
		respond := response.answerQualifiedPlan
		if i == 1 {
			respond = response.answerQualifiedPreApply
		}
		before := len(nonces)
		sign := func(context.Context, []byte) ([]byte, error) {
			t.Fatal("signed without qualified review")
			return nil, ErrConflict
		}
		read := func(context.Context) ([32]byte, error) {
			t.Fatal("read custody without qualified review")
			return pin, ErrConflict
		}
		got, sig, err := respond(ctx, NewStore(owner), NewStore(pool), authority, source, plan.ResponseKey, sign, [32]byte{44, byte(i)}, plan, read, qualifiedPlanReview{})
		if err != ErrConflict || got != (teardownproof.PairedRevalidation{}) || sig != nil || len(nonces) != before || ctx.Err() != nil {
			t.Fatal("expected qualified refusal", i, err)
		}
	}
	for failAt := 0; failAt <= 4; failAt++ {
		challenge := nonce
		if failAt != 0 {
			challenge[1] = byte(failAt)
		}
		before, reads, signs := len(nonces), 0, 0
		check := func(step context.Context) {
			t.Helper()
			end, ok := step.Deadline()
			if !ok || end.After(time.Unix(response.expected.ExpiresAt, 0)) || assignmentReviewExpired(step) ||
				owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
				t.Fatal("unbounded callback or retained SQL connection")
			}
		}
		custody := func(step context.Context) ([32]byte, error) {
			check(step)
			reads++
			if reads == failAt {
				if reads%2 == 1 {
					return pin, ErrConflict
				}
				changed := pin
				changed[0] ^= 1
				return changed, nil
			}
			return pin, nil
		}
		sign := func(step context.Context, raw []byte) ([]byte, error) {
			check(step)
			if reads != 2 || signs != 0 || len(nonces) != before+4 {
				t.Fatal("unexpected signing order", reads, signs, len(nonces)-before)
			}
			signs++
			return ed25519.Sign(private, raw), nil
		}
		got, sig, err := response.answerPlan(ctx, NewStore(owner), NewStore(pool), authority, source, plan.ResponseKey, sign, challenge, plan, custody)
		if failAt != 0 {
			if err != ErrConflict || got != (teardownproof.PairedRevalidation{}) || sig != nil || ctx.Err() != nil ||
				reads != failAt || (signs == 1) != (failAt > 2) || len(nonces)-before != 2*(failAt-1) {
				t.Fatal("unexpected custody refusal", failAt, reads, signs, len(nonces)-before, err)
			}
			continue
		}
		if err != nil || got != response.expected || signs != 1 || reads != 4 || len(nonces) != before+8 ||
			!ed25519.Verify(public, review, sig) || ed25519.Verify(public, other, sig) || ed25519.Verify(public, plain, sig) {
			t.Fatal("missing or misbound HTTPS export observation", err)
		}
	}
}
