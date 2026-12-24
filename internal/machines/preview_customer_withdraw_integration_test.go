//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerPreviewWithdrawal(t *testing.T) {
	db, ctx := machinesDatabase(t)
	s := NewStore(db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	project := strings.Repeat("a", 32)
	ownerID, adminID := strings.Repeat("1", 32), strings.Repeat("2", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'A')`, project)
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES
 ($1,'owner@example.test','unused',false),($2,'admin@example.test','unused',true)`, ownerID, adminID)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, project, ownerID)
	owner := terminalTestPrincipal(t, db, ctx, ownerID)
	admin := terminalTestPrincipal(t, db, ctx, adminID)
	admin.User.PlatformAdmin = true
	revoked := terminalTestPrincipal(t, db, ctx, adminID)
	revoked.User.PlatformAdmin = true
	exec(`UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.SessionID)

	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const origin = "https://apps.example.org"
	const action = "preview.customer.withdraw"
	installation := [32]byte{1}
	request := func(p auth.Principal) context.Context {
		return audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}
	assignments := make(map[customerReservation]customerPreviewAssignment)
	reserve := func(expected int64) customerReservation {
		t.Helper()
		a := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, expected)
		b, err := s.reserveCustomerPreview(request(owner), owner, installation, dashboard, shared, project, origin, expected, a)
		if err != nil {
			t.Fatal(err)
		}
		assignments[b] = a
		return b
	}
	issue := func(b customerReservation) (customerProofChallenge, error) {
		return s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, b, assignments[b], 300)
	}
	observe := func(b customerReservation, read func(context.Context, string) (string, error)) ([32]byte, error) {
		return s.observeCustomerProof(request(admin), admin, installation, dashboard, shared, project, b, assignments[b], read)
	}
	withdraw := func(p auth.Principal, i [32]byte, b customerReservation, reason string) error {
		short, cancel := context.WithTimeout(request(p), 5*time.Second)
		defer cancel()
		return s.withdrawCustomerPreview(short, p, i, project, b, reason)
	}
	checkWithdrawal := func(b customerReservation) {
		t.Helper()
		var ok bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_customer_withdrawals
 WHERE binding_id=$1 AND actor_id=$2 AND reason='revoked' AND withdrawn_at IS NOT NULL)`, b.BindingID, adminID).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("missing withdrawal", err)
		}
		row := wantAudit(t, ctx, db, action, adminID, project, b.BindingID, "")
		if len(row.Details) != 1 || row.Details["generation"] != json.Number(strconv.FormatInt(b.Generation, 10)) || !row.Admin || row.Authn != string(audit.AuthnSession) || row.Session != admin.SessionID || row.Reason != "revoked" || row.Outcome != "succeeded" {
			t.Fatalf("withdrawal audit: %+v", row)
		}
	}

	old := reserve(0)
	current := reserve(old.Generation)
	for _, p := range []auth.Principal{owner, revoked} {
		if err := withdraw(p, installation, current, "revoked"); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("inactive session or nonadministrator", err)
		}
	}
	exec(`UPDATE auth_users SET platform_admin=false WHERE id=$1`, adminID)
	if err := withdraw(admin, installation, current, "revoked"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("demoted administrator", err)
	}
	exec(`UPDATE auth_users SET platform_admin=true WHERE id=$1`, adminID)
	if err := withdraw(admin, installation, current, "unknown"); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown reason", err)
	}
	if err := withdraw(admin, [32]byte{2}, current, "revoked"); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong installation", err)
	}
	for _, b := range []customerReservation{old, {BindingID: old.BindingID, Generation: current.Generation}, {BindingID: current.BindingID, Generation: old.Generation}} {
		if err := withdraw(admin, installation, b, "revoked"); !errors.Is(err, ErrConflict) {
			t.Fatal("stale or mismatched reservation", err)
		}
	}

	exec(`ALTER TABLE audit_events ADD CONSTRAINT refuse_withdraw CHECK (action <> 'preview.customer.withdraw') NOT VALID`)
	if err := withdraw(admin, installation, current, "revoked"); err == nil {
		t.Fatal("withdrawal committed without audit")
	}
	exec(`ALTER TABLE audit_events DROP CONSTRAINT refuse_withdraw`)
	short := terminalTestPrincipal(t, db, ctx, adminID)
	exec(`CREATE FUNCTION wait_for_withdraw_window() RETURNS trigger LANGUAGE plpgsql AS $$
 DECLARE deadline timestamptz;
 BEGIN
 SELECT expires_at INTO STRICT deadline FROM auth_sessions WHERE id=NEW.auth_session_id;
 IF deadline>clock_timestamp()+interval '3 seconds' THEN RAISE EXCEPTION 'unexpected long wait'; END IF;
 PERFORM pg_sleep_until(deadline + interval '10 milliseconds');
 RETURN NEW;
 END $$`)
	exec(`CREATE TRIGGER delay_withdraw BEFORE INSERT ON audit_events
 FOR EACH ROW WHEN (NEW.action='preview.customer.withdraw') EXECUTE FUNCTION wait_for_withdraw_window()`)
	exec(`UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, short.SessionID)
	if err := withdraw(short, installation, current, "revoked"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("late withdrawal", err)
	}
	exec("DROP TRIGGER delay_withdraw ON audit_events")
	var clean bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM preview_customer_withdrawals)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action=$1)`, action).Scan(&clean); err != nil || !clean {
		t.Fatal("refusal or failed audit left withdrawal state", err)
	}

	// Commit withdrawal before returning a correct answer to an already
	// authorized lookup. Verification must recheck the binding under lock.
	challenge, err := issue(current)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	receipt, err := observe(current, func(context.Context, string) (string, error) {
		called = true
		if err := withdraw(admin, installation, current, "revoked"); err != nil {
			t.Fatal(err)
		}
		return challenge.Value, nil
	})
	if !called || !errors.Is(err, ErrConflict) || receipt != ([32]byte{}) {
		t.Fatal("unexpected result for interrupted observation", err)
	}
	if err := withdraw(admin, installation, current, "revoked"); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate withdrawal", err)
	}
	receipt, err = observe(current, func(context.Context, string) (string, error) {
		t.Fatal("withdrawn binding reached the reader")
		return challenge.Value, nil
	})
	if !errors.Is(err, ErrConflict) || receipt != ([32]byte{}) {
		t.Fatal("unexpected result after withdrawal", err)
	}
	checkWithdrawal(current)
	if err = db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM preview_customer_proofs)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action='preview.customer.verify')`).Scan(&clean); err != nil || !clean {
		t.Fatal("withdrawn proof persisted", err)
	}

	// No existing challenge can mask the withdrawal with a duplicate error.
	pending := reserve(current.Generation)
	if err = withdraw(admin, installation, pending, "revoked"); err != nil {
		t.Fatal(err)
	}
	if c, err := issue(pending); !errors.Is(err, ErrConflict) || c != (customerProofChallenge{}) {
		t.Fatal("issued after withdrawal", err)
	}
	checkWithdrawal(pending)

	verifyFresh := func(expected int64) (customerReservation, [32]byte) {
		t.Helper()
		b := reserve(expected)
		next, err := issue(b)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := observe(b, func(context.Context, string) (string, error) { return next.Value, nil })
		if err != nil || pin == ([32]byte{}) {
			t.Fatal("fresh generation did not recover", err)
		}
		wantAudit(t, ctx, db, "preview.customer.verify", adminID, project, b.BindingID, "")
		return b, pin
	}
	// The operator publishes a fixed decision independently of the SQL
	// checks. Withdrawal here must suffice even before a database update.
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	authorityFor := func(pin [32]byte, review customerDNSReview) customerAuthority {
		return customerAuthority{Key: [32]byte(public), Fetch: func(ctx context.Context, nonce [32]byte) (customerApproval, []byte, error) {
			return review.answerCustomerApproval(ctx, pin, 0, nonce, func(_ context.Context, msg []byte) ([]byte, error) {
				return ed25519.Sign(private, msg), nil
			})
		}}
	}
	// Each listener retains its original assignment, binding and receipt.
	listener := func(b customerReservation, pin [32]byte) func(bool) {
		t.Helper()
		a := assignments[b]
		authority := authorityFor(pin, fixedCustomerReview(installation, project, b, a))
		return previeworigin.CustomerTLSFixture(t, project, origin, b.Generation, func(checkCtx context.Context, p, o string, g int64) bool {
			return s.customerProofCurrent(checkCtx, authority, a, b, pin, p, o, g)
		})
	}
	fresh, receipt := verifyFresh(pending.Generation)
	a := assignments[fresh]
	review := fixedCustomerReview(installation, project, fresh, a)
	authority := authorityFor(receipt, review)
	wrongPin := receipt
	wrongPin[0] ^= 0xff
	wrongRevision := a
	wrongRevision.Revision[31] ^= 0xff
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !s.customerProofCurrent(ctx, authority, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("current proof rejected")
	}
	if s.customerProofCurrent(ctx, authority, a, fresh, wrongPin, project, origin, fresh.Generation) ||
		s.customerProofCurrent(ctx, authority, wrongRevision, fresh, receipt, project, origin, fresh.Generation) ||
		s.customerProofCurrent(ctx, authority, a, fresh, receipt, strings.Repeat("c", 32), origin, fresh.Generation) ||
		s.customerProofCurrent(ctx, authority, a, fresh, receipt, project, origin+":9443", fresh.Generation) ||
		s.customerProofCurrent(ctx, authority, a, fresh, receipt, project, origin, fresh.Generation+1) ||
		s.customerProofCurrent(cancelled, authority, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("mismatched or cancelled proof check accepted")
	}
	// A lagging signer with the correct key cannot lower the gateway's
	// independently retained restore floor.
	fenced := authority
	fenced.MinimumInvalidThrough = fresh.Generation - 1
	if s.customerProofCurrent(ctx, fenced, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("stale operator floor accepted")
	}
	fenced.Fetch = func(ctx context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		return review.answerCustomerApproval(ctx, receipt, fenced.MinimumInvalidThrough, nonce, func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(private, msg), nil })
	}
	if !s.customerProofCurrent(ctx, fenced, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("current floor rejected")
	}
	fenced.MinimumInvalidThrough = fresh.Generation
	fenced.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
		t.Fatal("contacted operator for locally invalidated generation")
		return customerApproval{}, nil, ErrConflict
	}
	if s.customerProofCurrent(ctx, fenced, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("invalidated generation accepted")
	}
	operatorHandshake := previeworigin.CustomerTLSFixture(t, project, origin, fresh.Generation, func(checkCtx context.Context, p, o string, g int64) bool {
		return s.customerProofCurrent(checkCtx, authority, a, fresh, receipt, p, o, g)
	})
	operatorHandshake(true)
	review.source.withdraw()
	operatorHandshake(false)
	if !s.customerProofMatches(ctx, a, fresh, receipt, project, origin, fresh.Generation) {
		t.Fatal("operator withdrawal changed SQL")
	}
	renewed := review.source.publish(*review.set)
	operatorHandshake(false)
	authority = authorityFor(receipt, renewed)
	operatorHandshake(true)
	handshake := listener(fresh, receipt)
	handshake(true)
	// A writer choosing the next generation or withdrawing this one may
	// still roll back. Refuse while it holds the lock, then check afresh.
	writer, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if err := execLock(ctx, writer, "preview-project:"+project); err != nil {
		t.Fatal(err)
	}
	// A blocking lock would also deny the handshake after the store's
	// two-second timeout. Require a decision before the caller times out.
	probe, stop := context.WithTimeout(ctx, time.Second)
	accepted := s.customerProofCurrent(probe, authority, a, fresh, receipt, project, origin, fresh.Generation)
	probeErr := probe.Err()
	stop()
	if accepted || probeErr != nil {
		t.Fatalf("expected prompt refusal under writer lock, accepted=%v err=%v", accepted, probeErr)
	}
	handshake(false)
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	handshake(true)
	proofCurrent := func(checkCtx context.Context, p, o string, g int64) bool {
		return s.customerProofCurrent(checkCtx, authority, a, fresh, receipt, p, o, g)
	}
	batchClosed := previeworigin.CustomerBatchFixture(t, project, origin, fresh.Generation, proofCurrent)
	requestClosed := previeworigin.CustomerRequestBatchFixture(t, project, origin, fresh.Generation, proofCurrent)
	idleClosed := previeworigin.CustomerIdleFixture(t, project, origin, fresh.Generation, proofCurrent)
	duplexClosed := previeworigin.CustomerDuplexFixture(t, project, origin, fresh.Generation, proofCurrent)
	if err := withdraw(admin, installation, fresh, "revoked"); err != nil {
		t.Fatal(err)
	}
	duplexClosed()
	checkWithdrawal(fresh)
	batchClosed()
	requestClosed()
	idleClosed()
	handshake(false)
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM preview_customer_proofs WHERE binding_id=$1 AND receipt_digest=$2)`, fresh.BindingID, receipt[:]).Scan(&clean); err != nil || !clean {
		t.Fatal("withdrawal lost verification receipt", err)
	}

	// A newer reservation alone supersedes the verified listener, even if
	// its origin is unchanged and the new proof has not yet been issued.
	replacement, replacementPin := verifyFresh(fresh.Generation)
	replacementHandshake := listener(replacement, replacementPin)
	replacementHandshake(true)
	last := reserve(replacement.Generation)
	replacementHandshake(false)
	// Keep the certificate and assignment valid beyond the proof deadline.
	challenge, err = s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, last, assignments[last], 3)
	if err != nil {
		t.Fatal(err)
	}
	lastPin, err := observe(last, func(context.Context, string) (string, error) { return challenge.Value, nil })
	if err != nil {
		t.Fatal(err)
	}
	expiring := listener(last, lastPin)
	expiring(true)
	exec("SELECT pg_sleep_until(to_timestamp($1)+interval '10 milliseconds')", challenge.ExpiresAt)
	expiring(false)
	var expired bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM preview_customer_proofs
 WHERE binding_id=$1 AND receipt_digest=$2 AND expires_at=$3
 AND to_timestamp(expires_at)<=clock_timestamp() AND clock_timestamp()<$4::timestamptz)`,
		last.BindingID, lastPin[:], challenge.ExpiresAt, assignments[last].Expires).Scan(&expired)
	if err != nil || !expired {
		t.Fatal("expected retained expired proof within the assignment window", err)
	}
}
