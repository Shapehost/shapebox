//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

// verifiedStreamBinding keeps the operator's signed decision current so the
// stream must observe the SQL withdrawal independently.
func verifiedStreamBinding(t *testing.T, s *Store, db *sql.DB, ctx context.Context) (customerAuthority, customerPreviewAssignment, customerReservation, [32]byte, func()) {
	t.Helper()
	ownerID, adminID := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES
 ($1,'stream-owner@example.test','unused',false),($2,'stream-admin@example.test','unused',true)`, ownerID, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, execProject, ownerID); err != nil {
		t.Fatal(err)
	}
	owner := terminalTestPrincipal(t, db, ctx, ownerID)
	admin := terminalTestPrincipal(t, db, ctx, adminID)
	admin.User.PlatformAdmin = true
	request := func(p auth.Principal) context.Context {
		return audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}

	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const origin = "https://apps.example.org"
	installation := [32]byte{1}
	a := customerPreviewFixtureAssignment(installation, dashboard, shared, execProject, origin, 0)
	b, err := s.reserveCustomerPreview(request(owner), owner, installation, dashboard, shared, execProject, origin, 0, a)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, execProject, b, a, 300)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := s.observeCustomerProof(request(admin), admin, installation, dashboard, shared, execProject, b, a, func(_ context.Context, got string) (string, error) {
		if got != origin {
			t.Fatal("unexpected proof origin", got)
		}
		return challenge.Value, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(private) })
	review := fixedCustomerReview(installation, execProject, b, a)
	authority := customerAuthority{Key: [32]byte(public), Fetch: func(ctx context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		return review.answerCustomerApproval(ctx, receipt, 0, nonce, func(_ context.Context, msg []byte) ([]byte, error) {
			return ed25519.Sign(private, msg), nil
		})
	}}
	if !s.customerProofCurrent(ctx, authority, a, b, receipt, execProject, origin, b.Generation) {
		t.Fatal("verified stream binding rejected")
	}
	withdraw := func() {
		t.Helper()
		short, cancel := context.WithTimeout(request(admin), streamCommitBudget)
		defer cancel()
		if err := s.withdrawCustomerPreview(short, admin, installation, execProject, b, "revoked"); err != nil {
			t.Fatal(err)
		}
	}
	return authority, a, b, receipt, withdraw
}
