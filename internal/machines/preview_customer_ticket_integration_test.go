//go:build integration

package machines

import (
	"errors"
	"testing"
)

func TestCustomerTicket(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	issue := func(id string) (PreviewTicket, error) {
		return s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, id, authority, proof)
	}
	consume := func(token, host string) (PreviewSession, error) {
		return s.consumeCustomerPreviewTicket(ctx, token, host, authority, proof)
	}
	r, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "customer", 8080, authority, a, b, receipt)
	if err != nil || replay {
		t.Fatal("customer route", err)
	}
	if got, err := issue(r.ID); !errors.Is(err, ErrConflict) || got != (PreviewTicket{}) {
		t.Fatal("ticket before discovery", err)
	}
	d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, r.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof); err != nil {
		t.Fatal(err)
	}

	// Discovery is complete. Only the live route deadline should cap both
	// the 30-second bootstrap ticket and the 10-minute browser session.
	err = db.QueryRowContext(ctx, `UPDATE preview_routes SET discovery_expires_at=clock_timestamp(),
 expires_at=clock_timestamp()+interval '20 seconds' WHERE id=$1 RETURNING expires_at`, r.ID).Scan(&r.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, r.ID); !errors.Is(err, ErrConflict) || got != (PreviewTicket{}) {
		t.Fatal("shared issuer accepted customer route", err)
	}
	first, err := issue(r.ID)
	if err != nil || first.Token == "" || first.RouteID != r.ID || first.ExpectedHost != r.ExpectedHost || !first.ExpiresAt.Equal(r.ExpiresAt) {
		t.Fatal("customer ticket identity or deadline", err)
	}
	second, err := issue(r.ID)
	if err != nil || second.Token == "" || second.Token == first.Token {
		t.Fatal("second ticket", err)
	}
	if got, err := issue(r.ID); !errors.Is(err, ErrQuotaExceeded) || got != (PreviewTicket{}) {
		t.Fatal("third live ticket", err)
	}
	if got, err := s.ConsumePreviewTicket(ctx, first.Token, r.ExpectedHost); !errors.Is(err, ErrConflict) || got != (PreviewSession{}) {
		t.Fatal("shared consumer accepted customer ticket", err)
	}
	if got, err := consume(first.Token, "other.apps.example.org"); err == nil || got != (PreviewSession{}) {
		t.Fatal("wrong customer host", err)
	}
	session, err := consume(first.Token, r.ExpectedHost)
	if err != nil || session.ID == "" || session.Token == "" || session.UserID != p.User.ID ||
		session.RouteID != r.ID || session.ExpectedHost != r.ExpectedHost || !session.ExpiresAt.Equal(r.ExpiresAt) {
		t.Fatal("customer session identity or deadline", err)
	}
	if got, err := consume(first.Token, r.ExpectedHost); err == nil || got != (PreviewSession{}) {
		t.Fatal("replayed customer ticket", err)
	}
	if got, err := consume(session.Token, r.ExpectedHost); err == nil || got != (PreviewSession{}) {
		t.Fatal("session used as bootstrap ticket", err)
	}

	// Fill the remaining browser slots. A refused exchange must preserve
	// the second ticket so it can be used once capacity returns.
	_, err = db.ExecContext(ctx, `INSERT INTO preview_browser_sessions(id,preview_id,token_hash,created_at,expires_at)
 SELECT md5(i::text),$1,sha256(convert_to(i::text,'UTF8')),statement_timestamp(),$2
 FROM generate_series(1,63) AS i`, r.ID, r.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := consume(second.Token, r.ExpectedHost); !errors.Is(err, ErrQuotaExceeded) || got != (PreviewSession{}) {
		t.Fatal("browser session quota", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM preview_browser_sessions WHERE preview_id=$1 AND id=md5('1')`, r.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := consume(second.Token, r.ExpectedHost); err != nil || got.ID == "" || got.ID == session.ID {
		t.Fatal("customer ticket lost on quota refusal", err)
	}

	shared, _, err := s.CreatePreview(ctx, p, execProject, start.MachineID, "shared", 8080, "shared.preview.test")
	if err != nil {
		t.Fatal(err)
	}
	sd, _, err := s.PreviewDiscovery(ctx, p, execProject, start.MachineID, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompletePreviewDiscovery(ctx, cert, previewResult(sd)); err != nil {
		t.Fatal(err)
	}
	if got, err := issue(shared.ID); !errors.Is(err, ErrConflict) || got != (PreviewTicket{}) {
		t.Fatal("customer issuer accepted shared route", err)
	}
	ticket, err := s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := consume(ticket.Token, shared.ExpectedHost); !errors.Is(err, ErrConflict) || got != (PreviewSession{}) {
		t.Fatal("customer consumer accepted shared ticket", err)
	}
	if _, err := s.ConsumePreviewTicket(ctx, ticket.Token, shared.ExpectedHost); err != nil {
		t.Fatal("shared ticket lost on customer refusal", err)
	}
}
