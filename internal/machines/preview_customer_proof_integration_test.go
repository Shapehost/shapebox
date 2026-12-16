//go:build integration

package machines

import (
	"context"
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

func TestCustomerPreviewProof(t *testing.T) {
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
	setAdmin := func(active bool) { exec(`UPDATE auth_users SET platform_admin=$1 WHERE id=$2`, active, adminID) }

	const origin = "https://apps.example.org"
	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const issueAction, verifyAction = "preview.customer.issue", "preview.customer.verify"
	installation, other := [32]byte{1}, [32]byte{2}
	request := func(p auth.Principal) context.Context {
		return audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}
	assignments := make(map[int64]customerPreviewAssignment)
	reserve := func(expected int64) customerReservation {
		t.Helper()
		a := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, expected)
		a.Expires = time.Now().Add(10 * time.Minute).Truncate(time.Microsecond)
		b, err := s.reserveCustomerPreview(request(owner), owner, installation, dashboard, shared, project, origin, expected, a)
		if err != nil {
			t.Fatal(err)
		}
		assignments[b.Generation] = a
		return b
	}
	issue := func(p auth.Principal, i [32]byte, b customerReservation) (customerProofChallenge, error) {
		return s.issueCustomerProof(request(p), p, i, dashboard, shared, project, b, assignments[b.Generation], 300)
	}
	verify := func(p auth.Principal, i [32]byte, b customerReservation, a previeworigin.TXTObservation) ([32]byte, error) {
		return s.verifyCustomerProof(request(p), p, i, dashboard, shared, project, b, assignments[b.Generation], a)
	}
	denyIssue := func(p auth.Principal, i [32]byte, b customerReservation, want error) {
		t.Helper()
		if c, err := issue(p, i, b); !errors.Is(err, want) || c != (customerProofChallenge{}) {
			t.Fatalf("expected issue refusal %v, got %v, empty=%t", want, err, c == (customerProofChallenge{}))
		}
	}
	denyVerify := func(p auth.Principal, i [32]byte, b customerReservation, a previeworigin.TXTObservation, want error) {
		t.Helper()
		if receipt, err := verify(p, i, b, a); !errors.Is(err, want) || receipt != ([32]byte{}) {
			t.Fatalf("expected verification refusal %v, got %v, empty=%t", want, err, receipt == ([32]byte{}))
		}
	}
	checkAudit := func(action string, b customerReservation) {
		t.Helper()
		row := wantAudit(t, ctx, db, action, adminID, project, b.BindingID, "")
		if !row.Admin || row.Session != admin.SessionID || row.Authn != string(audit.AuthnSession) || row.Outcome != "succeeded" || len(row.Details) != 1 || row.Details["generation"] != json.Number(strconv.FormatInt(b.Generation, 10)) {
			t.Fatalf("incorrect audit actor or outcome for %s", action)
		}
	}
	observe := func(b customerReservation) previeworigin.TXTObservation {
		t.Helper()
		c, err := issue(admin, installation, b)
		if err != nil {
			t.Fatal(err)
		}
		if c.Name != "_shapebox-preview.apps.example.org" || !strings.HasPrefix(c.Value, "shapebox-preview-v1=") || c.IssuedAt <= 0 || c.ExpiresAt-c.IssuedAt != 300 {
			t.Fatal("incorrect TXT challenge or validity window")
		}
		checkAudit(issueAction, b)
		return previeworigin.TXTObservation{Name: c.Name, Values: []string{c.Value}, Authoritative: true, ObservedAt: c.IssuedAt}
	}

	// Reuse the exact origin. The old challenge must still be bound to the
	// previous generation, even when both answers have the same TXT name.
	old := reserve(0)
	previous := observe(old)
	b := reserve(old.Generation)
	denyIssue(admin, installation, old, ErrConflict)
	denyVerify(admin, installation, old, previous, ErrConflict)
	for _, p := range []auth.Principal{owner, revoked} {
		denyIssue(p, installation, b, ErrUnauthorized)
	}
	setAdmin(false)
	denyIssue(admin, installation, b, ErrUnauthorized)
	setAdmin(true)
	denyIssue(admin, other, b, ErrConflict)
	approved := assignments[b.Generation]
	if c, err := s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, b, approved, 700); !errors.Is(err, ErrUnauthorized) || c != (customerProofChallenge{}) {
		t.Fatalf("challenge outlasting assignment: got %v, empty=%t", err, c == (customerProofChallenge{}))
	}
	// Keep the deployment arguments consistent with each altered assignment.
	// A valid replacement must still fail against the original reservation.
	changes := []struct {
		name   string
		change func(*customerPreviewAssignment)
	}{
		{"origin", func(a *customerPreviewAssignment) { a.Origin = "https://sibling.example.org" }},
		{"revision", func(a *customerPreviewAssignment) { a.Revision[31] ^= 1 }},
		{"shorter expiry", func(a *customerPreviewAssignment) { a.Expires = a.Expires.Add(-time.Minute) }},
		{"later expiry", func(a *customerPreviewAssignment) { a.Expires = a.Expires.Add(time.Nanosecond) }},
		{"shared", func(a *customerPreviewAssignment) { a.Shared = "https://alternate.example.net" }},
		{"dashboard", func(a *customerPreviewAssignment) { a.Dashboard = "https://alternate.example.com" }},
	}
	for _, tc := range changes {
		denied := approved
		tc.change(&denied)
		if c, err := s.issueCustomerProof(request(admin), admin, installation, denied.Dashboard, denied.Shared, project, b, denied, 300); !errors.Is(err, ErrUnauthorized) || c != (customerProofChallenge{}) {
			t.Fatalf("changed %s on issue: got %v, empty=%t", tc.name, err, c == (customerProofChallenge{}))
		}
	}

	// A failed audit must roll back both the write and the public result.
	exec(`ALTER TABLE audit_events ADD CONSTRAINT refuse_issue CHECK (action <> 'preview.customer.issue') NOT VALID`)
	if c, err := issue(admin, installation, b); err == nil || c != (customerProofChallenge{}) {
		t.Fatalf("failed issue audit leaked a challenge or returned success: %v", err)
	}
	exec(`ALTER TABLE audit_events DROP CONSTRAINT refuse_issue`)
	answer := observe(b)
	for _, tc := range changes {
		denied := approved
		tc.change(&denied)
		if receipt, err := s.verifyCustomerProof(request(admin), admin, installation, denied.Dashboard, denied.Shared, project, b, denied, answer); !errors.Is(err, ErrUnauthorized) || receipt != ([32]byte{}) {
			t.Fatalf("changed %s on verification: got %v, empty=%t", tc.name, err, receipt == ([32]byte{}))
		}
	}
	denyIssue(admin, installation, b, ErrConflict)
	for _, p := range []auth.Principal{owner, revoked} {
		denyVerify(p, installation, b, answer, ErrUnauthorized)
	}
	setAdmin(false)
	denyVerify(admin, installation, b, answer, ErrUnauthorized)
	setAdmin(true)
	denyVerify(admin, other, b, answer, ErrConflict)
	for _, change := range []func(*previeworigin.TXTObservation){
		func(a *previeworigin.TXTObservation) { a.Values = previous.Values },
		func(a *previeworigin.TXTObservation) { a.Values = []string{a.Values[0], a.Values[0]} },
		func(a *previeworigin.TXTObservation) { a.Authoritative = false },
		func(a *previeworigin.TXTObservation) { a.Aliased = true },
		func(a *previeworigin.TXTObservation) { a.ObservedAt-- },
	} {
		bad := answer
		change(&bad)
		denyVerify(admin, installation, b, bad, ErrInvalid)
	}
	exec(`ALTER TABLE audit_events ADD CONSTRAINT refuse_verify CHECK (action <> 'preview.customer.verify') NOT VALID`)
	if receipt, err := verify(admin, installation, b, answer); err == nil || receipt != ([32]byte{}) {
		t.Fatalf("failed verification audit leaked a receipt or returned success: %v", err)
	}
	exec(`ALTER TABLE audit_events DROP CONSTRAINT refuse_verify`)

	var proofs int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_customer_proofs`).Scan(&proofs); err != nil || proofs != 0 {
		t.Fatalf("unexpected proofs before consumption: %d, %v", proofs, err)
	}

	// Both transactions must reach PostgreSQL before either can consume.
	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if err = execLock(ctx, lock, "preview-project:"+project); err != nil {
		t.Fatal(err)
	}
	type result struct {
		receipt [32]byte
		err     error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() {
			receipt, err := verify(admin, installation, b, answer)
			done <- result{receipt, err}
		}()
	}
	deadline := time.After(5 * time.Second)
	for {
		var n int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("verification transactions did not overlap")
		case early := <-done:
			t.Fatalf("verification returned before lock release: %v", early.err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || winner.receipt == ([32]byte{}) || !errors.Is(loser.err, ErrConflict) || loser.receipt != ([32]byte{}) {
		t.Fatalf("expected exactly one receipt, errors %v and %v", winner.err, loser.err)
	}
	var stored bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM preview_customer_proofs p
 JOIN preview_customer_challenges c USING(binding_id)
 WHERE binding_id=$1 AND c.actor_id=$2 AND p.actor_id=$2 AND p.receipt_digest=$3
 AND p.observed_at=$4 AND p.verified_at<c.expires_at AND c.issued_at=$4)`, b.BindingID, adminID, winner.receipt[:], answer.ObservedAt).Scan(&stored)
	if err != nil || !stored {
		t.Fatalf("committed receipt does not match winner: %v", err)
	}
	denyVerify(admin, installation, b, answer, ErrConflict)
	checkAudit(issueAction, b)
	checkAudit(verifyAction, b)
	if len(auditEvents(t, ctx, db, verifyAction, old.BindingID)) != 0 {
		t.Fatal("verified a superseded binding")
	}

	// Stall after the authorization and journal inserts. Crossing either
	// deadline during the audit write must roll back the entire transition.
	next := reserve(b.Generation)
	short := terminalTestPrincipal(t, db, ctx, adminID)
	exec(`CREATE FUNCTION wait_for_proof_window() RETURNS trigger LANGUAGE plpgsql AS $$
 DECLARE deadline timestamptz;
 BEGIN
 IF NEW.action='preview.customer.issue' THEN
  SELECT expires_at INTO STRICT deadline FROM auth_sessions WHERE id=NEW.auth_session_id;
 ELSE
  SELECT to_timestamp(expires_at) INTO STRICT deadline FROM preview_customer_challenges WHERE binding_id=NEW.target_id;
 END IF;
 IF deadline>clock_timestamp()+interval '3 seconds' THEN RAISE EXCEPTION 'unexpected long wait'; END IF;
 PERFORM pg_sleep_until(deadline + interval '10 milliseconds');
 RETURN NEW;
 END $$`)
	exec(`CREATE TRIGGER delay_issue BEFORE INSERT ON audit_events
 FOR EACH ROW WHEN (NEW.action='preview.customer.issue') EXECUTE FUNCTION wait_for_proof_window()`)
	exec(`UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, short.SessionID)
	denyIssue(short, installation, next, audit.ErrCommitWindow)
	exec("DROP TRIGGER delay_issue ON audit_events")
	challenge, err := s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, next, assignments[next.Generation], 3)
	if err != nil {
		t.Fatal(err)
	}
	exec(`CREATE TRIGGER delay_verify BEFORE INSERT ON audit_events
 FOR EACH ROW WHEN (NEW.action='preview.customer.verify') EXECUTE FUNCTION wait_for_proof_window()`)
	last := previeworigin.TXTObservation{Name: challenge.Name, Values: []string{challenge.Value}, Authoritative: true, ObservedAt: challenge.IssuedAt}
	denyVerify(admin, installation, next, last, audit.ErrCommitWindow)
	exec("DROP TRIGGER delay_verify ON audit_events")
	denyVerify(admin, installation, next, last, ErrConflict)
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM preview_customer_proofs WHERE binding_id=$1", next.BindingID).Scan(&proofs); err != nil || proofs != 0 || len(auditEvents(t, ctx, db, verifyAction, next.BindingID)) != 0 {
		t.Fatal("late verification persisted proof or audit event", err)
	}
}
