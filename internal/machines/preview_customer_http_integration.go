//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// CustomerHTTPFixture uses the disposable HTTP installation's authenticated
// bootstrap owner for the audited reservation, proof and withdrawal. Only
// the DNS answer and independent operator are simulated.
func CustomerHTTPFixture(t *testing.T, s *Store, p auth.Principal, ctx context.Context, project, dashboard, shared, origin string) (*CustomerPreview, func()) {
	t.Helper()
	ctx = audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	registration, err := previeworigin.CustomerRegistration(dashboard, shared, origin)
	if err != nil {
		t.Fatal("customer registration", err)
	}
	installation := [32]byte{1}
	a := customerPreviewAssignment{
		Revision: [32]byte{9}, Installation: installation, Dashboard: dashboard, Shared: shared,
		Project: project, Origin: origin, Registration: registration,
		Generation: 1, Expires: time.Now().UTC().Add(time.Hour),
	}
	b, err := s.reserveCustomerPreview(ctx, p, installation, dashboard, shared, project, origin, 0, a)
	if err != nil {
		t.Fatal("customer reservation", err)
	}
	challenge, err := s.issueCustomerProof(ctx, p, installation, dashboard, shared, project, b, a, 300)
	if err != nil {
		t.Fatal("customer challenge", err)
	}
	var source customerReviewSource
	review := source.publish(customerAuthoritySet{installation: installation, project: project, binding: b, assignment: a, origin: origin})
	receipt, err := s.observeReviewedCustomerProof(ctx, p, dashboard, shared, review, func(_ context.Context, got string, _ []netip.Addr) (string, error) {
		if got != origin {
			t.Fatal("unexpected proof origin")
		}
		return challenge.Value, nil
	})
	if err != nil {
		t.Fatal("customer observation", err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(private) })
	authority := customerAuthority{Key: [32]byte(public), Fetch: func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		return review.answerCustomerApproval(check, receipt, 0, nonce, func(_ context.Context, msg []byte) ([]byte, error) {
			return ed25519.Sign(private, msg), nil
		})
	}}
	if !s.customerProofCurrent(ctx, authority, a, b, receipt, project, origin, b.Generation) {
		t.Fatal("customer proof rejected")
	}
	// Keep the operator decision current to exercise independent SQL withdrawal.
	withdraw := func() {
		t.Helper()
		if err := s.withdrawCustomerPreview(ctx, p, installation, project, b, "revoked"); err != nil {
			t.Fatal("customer withdrawal", err)
		}
	}
	return &CustomerPreview{store: s, authority: authority, proof: customerRouteProof{a, b, receipt}}, withdraw
}
