//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net/netip"
	"sync/atomic"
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
	return CustomerHTTPWithdrawalFixture(t, s, p, ctx, project, dashboard, shared, origin, false)
}

// CustomerHTTPWithdrawalFixture can withdraw the simulated operator's
// approval while keeping the audited SQL reservation and proof intact.
func CustomerHTTPWithdrawalFixture(t *testing.T, s *Store, p auth.Principal, ctx context.Context, project, dashboard, shared, origin string, operatorOnly bool) (*CustomerPreview, func()) {
	t.Helper()
	return customerHTTPFixture(t, s, p, p, ctx, project, dashboard, shared, origin, operatorOnly, nil)
}

// CustomerHTTPHandoffFixture follows a non-platform project owner's
// reservation through proof and withdrawal by a separate administrator.
func CustomerHTTPHandoffFixture(t *testing.T, s *Store, owner, admin auth.Principal, ctx context.Context, project, dashboard, shared, origin string) (*CustomerPreview, func()) {
	t.Helper()
	if owner.User.PlatformAdmin || !admin.User.PlatformAdmin || owner.User.ID == admin.User.ID || owner.SessionID == admin.SessionID {
		t.Fatal("expected independent owner and administrator sessions")
	}
	binding, withdraw := customerHTTPFixture(t, s, owner, admin, ctx, project, dashboard, shared, origin, false, nil)
	b := binding.proof.reservation
	var last int64
	check := func(action string, actor auth.Principal) {
		t.Helper()
		var count int
		var seq int64
		err := s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(max(seq) FILTER (
 WHERE actor_kind='user' AND actor_id=$3 AND authn_method='session' AND auth_session_id=$4
 AND platform_admin=$5 AND project_id=$6 AND details->'generation'=to_jsonb($7::bigint)), 0)
 FROM audit_events WHERE action=$1 AND target_id=$2 AND outcome='succeeded'`,
			action, b.BindingID, actor.User.ID, actor.SessionID, actor.User.PlatformAdmin, project, b.Generation).Scan(&count, &seq)
		if err != nil || count != 1 || seq <= last {
			t.Fatal("missing or inconsistent customer handoff audit", action, err)
		}
		last = seq
	}
	check("preview.customer.reserve", owner)
	check("preview.customer.issue", admin)
	check("preview.customer.verify", admin)
	return binding, func() {
		t.Helper()
		withdraw()
		check("preview.customer.withdraw", admin)
	}
}

type CustomerFixtureInputs struct {
	Scope        previeworigin.CustomerScope
	Path, Socket string
	Pin, Key     [32]byte
	Floor        int64
}

func customerHTTPFixture(t *testing.T, s *Store, owner, admin auth.Principal, ctx context.Context, project, dashboard, shared, origin string, operatorOnly bool, inputs *CustomerFixtureInputs) (*CustomerPreview, func()) {
	t.Helper()
	ownerCtx := audit.WithRequest(ctx, audit.Request{UserID: owner.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: owner.SessionID})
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
	b, err := s.reserveCustomerPreview(ownerCtx, owner, installation, dashboard, shared, project, origin, 0, a)
	if err != nil {
		t.Fatal("customer reservation", err)
	}
	if owner.User.ID != admin.User.ID {
		if got, err := s.issueCustomerProof(ownerCtx, owner, installation, dashboard, shared, project, b, a, 300); err != ErrUnauthorized || got != (customerProofChallenge{}) {
			t.Fatal("expected owner challenge refusal", err)
		}
	}
	ctx = audit.WithRequest(ctx, audit.Request{UserID: admin.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: admin.SessionID})
	challenge, err := s.issueCustomerProof(ctx, admin, installation, dashboard, shared, project, b, a, 300)
	if err != nil {
		t.Fatal("customer challenge", err)
	}
	var source customerReviewSource
	review := source.publish(customerAuthoritySet{installation: installation, project: project, binding: b, assignment: a, origin: origin})
	record, err := s.observeReviewedCustomerProof(ctx, admin, dashboard, shared, review, func(_ context.Context, got string, _ []netip.Addr) (string, error) {
		if got != origin {
			t.Fatal("unexpected proof origin")
		}
		return challenge.Value, nil
	})
	if err != nil {
		t.Fatal("customer observation", err)
	}
	receipt := record.receipt
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(private) })
	var calls atomic.Int64
	challenges := make(chan [32]byte, 2)
	authority := customerAuthority{Key: [32]byte(public), Fetch: func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		// Later gateway requests may call this authority concurrently.
		if n := calls.Add(1); n <= 2 {
			challenges <- nonce
		}
		return review.answerCustomerApproval(check, receipt, 0, nonce, func(_ context.Context, msg []byte) ([]byte, error) {
			return ed25519.Sign(private, msg), nil
		})
	}}
	raw, pin := []byte(record.raw), record.pin
	if record.expires != challenge.ExpiresAt || sha256.Sum256(raw) != pin {
		t.Fatal("wrong committed proof expiry or record pin")
	}
	scope := previeworigin.CustomerScope{Installation: installation, Project: project, Binding: b.BindingID, Origin: origin, Generation: uint64(b.Generation)}
	load := customerHTTPRecordLoader(t, s, ctx, scope, dashboard, shared, authority, review, receipt, record.expires, raw, pin, inputs)
	var nonces [2][32]byte
	var binding *CustomerPreview
	for attempt := int64(1); attempt <= 2; attempt++ {
		binding, err = load()
		if err != nil || binding == nil || calls.Load() != attempt {
			t.Fatalf("customer record load %d did not obtain a fresh approval: %v", attempt, err)
		}
		nonces[attempt-1] = <-challenges
	}
	if nonces[0] == [32]byte{} || nonces[1] == [32]byte{} || nonces[0] == nonces[1] {
		t.Fatal("missing or reused approval challenge")
	}
	// Give the reload probe its own endpoint and counter. A stream can
	// still be checking the same operator when withdrawal commits.
	var probes atomic.Int64
	probe := authority
	probe.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		probes.Add(1)
		return authority.Fetch(check, nonce)
	}
	reload := customerHTTPRecordLoader(t, s, ctx, scope, dashboard, shared, probe, review, receipt, record.expires, raw, pin, nil)
	if got, err := reload(); err != nil || got == nil || probes.Load() != 1 {
		t.Fatal("customer reload probe did not obtain approval", err)
	}
	withdraw := func() {
		t.Helper()
		if operatorOnly {
			source.withdraw()
			if got, err := reload(); err == nil || got != nil || probes.Load() != 2 || ctx.Err() != nil {
				t.Fatal("operator withdrawal must reject the record after lookup", err)
			}
			if !s.customerProofMatches(ctx, a, b, receipt, project, origin, b.Generation) {
				t.Fatal("operator withdrawal lost the live SQL binding")
			}
			return
		}
		if err := s.withdrawCustomerPreview(ctx, admin, installation, project, b, "revoked"); err != nil {
			t.Fatal("customer withdrawal", err)
		}
		if got, err := reload(); err == nil || got != nil || probes.Load() != 1 || ctx.Err() != nil {
			t.Fatal("withdrawn customer record must fail before operator lookup", err)
		}
		// Check the independent operator without consulting the withdrawn SQL row.
		var nonce [32]byte
		rand.Read(nonce[:])
		decision, sig, err := authority.Fetch(ctx, nonce)
		want := customerApproval{Installation: installation, Project: project, BindingID: b.BindingID,
			Generation: b.Generation, Assignment: a.commitment(b.BindingID), Receipt: receipt}
		msg, encodeErr := want.message(nonce)
		if err != nil || encodeErr != nil || decision != want || !ed25519.Verify(public, msg, sig) || ctx.Err() != nil {
			t.Fatal("SQL withdrawal lost independent approval", err, encodeErr)
		}
	}
	return binding, withdraw
}
