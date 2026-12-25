//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestCustomerRouteFencedRestore(t *testing.T) {
	backup := customerArchive(t, 3, 0)
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	const key = "restore-route"
	issue := func() (PreviewRoute, bool, error) {
		return s.createCustomerPreview(ctx, p, execProject, start.MachineID, key, 8080, authority, a, b, receipt)
	}
	route, replay, err := issue()
	if err != nil || replay || route.ID == "" {
		t.Fatal("issue before backup", err)
	}
	if got, replayed, err := issue(); err != nil || !replayed || got != route {
		t.Fatal("replay before backup", err)
	}

	snapshot := func(conn *sql.DB) string {
		t.Helper()
		var row string
		var count int
		if err := conn.QueryRowContext(ctx, `SELECT to_jsonb(r)::text, count(*) OVER ()
 FROM preview_routes r WHERE project_id=$1 AND machine_id=$2`, execProject, start.MachineID).Scan(&row, &count); err != nil || count != 1 {
			t.Fatal("expected exactly one route for the machine", count, err)
		}
		return row
	}
	original := snapshot(db)

	// Compare the same pending route across identical session fences.
	before := backup(ctx, db)
	withdraw()
	after := backup(ctx, db)
	check := func(target *sql.DB, withdrawn bool) {
		t.Helper()
		restored := NewStore(target)
		var matches bool
		err := target.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_routes r
 JOIN auth_sessions s ON s.id=r.auth_session_id
 JOIN preview_customer_proofs p ON p.binding_id=r.customer_binding_id
 WHERE r.id=$1 AND r.request_key=$2 AND r.expected_host=$3 AND r.customer_binding_id=$4
 AND s.id=$5 AND s.revoked_at IS NOT NULL AND r.revoked_at IS NULL
 AND p.receipt_digest=$6 AND p.expires_at>extract(epoch FROM clock_timestamp())
 AND EXISTS(SELECT FROM preview_customer_withdrawals WHERE binding_id=r.customer_binding_id)=$7)`,
			route.ID, key, route.ExpectedHost, b.BindingID, p.SessionID, receipt[:], withdrawn).Scan(&matches)
		if err != nil || !matches {
			t.Fatal("unexpected restored route, proof or session", withdrawn, err)
		}
		if restored.customerProofMatches(ctx, a, b, receipt, execProject, a.Origin, b.Generation) == withdrawn {
			t.Fatal("restored proof disagrees with withdrawal history", withdrawn)
		}
		if snapshot(target) != original {
			t.Fatal("restore changed the pending route")
		}
		checked := authority
		if !withdrawn {
			// Only the independent floor knows about the later withdrawal.
			checked.MinimumInvalidThrough = b.Generation
		}
		checked.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
			t.Fatal("withdrawn route reached operator")
			return customerApproval{}, nil, nil
		}
		refuse := func(principal auth.Principal, requestKey string, want error) {
			t.Helper()
			got, replayed, err := restored.createCustomerPreview(ctx, principal, execProject, start.MachineID, requestKey, 8080, checked, a, b, receipt)
			if !errors.Is(err, want) || replayed || got != (PreviewRoute{}) {
				t.Fatal("restored admission", withdrawn, requestKey, want, err)
			}
			if snapshot(target) != original {
				t.Fatal("refusal changed the restored route", withdrawn, requestKey)
			}
		}
		fresh := terminalTestPrincipal(t, target, ctx, "operator")
		for _, requestKey := range []string{key, "restore-new-route"} {
			refuse(p, requestKey, ErrUnauthorized)
			refuse(fresh, requestKey, ErrConflict)
		}
	}
	check(before(), false)
	check(after(), true)
}

func TestCustomerAccessFencedRestore(t *testing.T) {
	backup := customerArchive(t, 3, 1)
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "restore-access", 8080, authority, a, b, receipt)
	if err != nil || replay {
		t.Fatal("issue before backup", err)
	}
	discovery, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(discovery), authority, proof); err != nil {
		t.Fatal(err)
	}
	source := CustomerPreview{store: s, authority: authority, proof: proof}
	if got, err := source.GetPreview(ctx, p, execProject, start.MachineID, route.ID); err != nil || got.ID != route.ID || got.Phase != "ready" {
		t.Fatal("management read before backup", err)
	}
	issue := func() PreviewTicket {
		t.Helper()
		ticket, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
		if err != nil {
			t.Fatal(err)
		}
		return ticket
	}
	used := issue()
	host := route.ExpectedHost
	browser, err := s.consumeCustomerPreviewTicket(ctx, used.Token, host, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	unused := issue()
	hash, err := previewTokenHash(unused.Token, "bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	restore := backup(ctx, db)
	target := restore()
	restored := NewStore(target)
	if !restored.customerProofMatches(ctx, a, b, receipt, execProject, a.Origin, b.Generation) {
		t.Fatal("expected current proof after restore")
	}

	// The ticket remains unspent. The copied dashboard and browser
	// sessions must both be revoked even while the ticket is live.
	var original string
	if err := target.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM preview_routes r
 WHERE id=$1 AND auth_session_id=$2 AND customer_binding_id=$3 AND phase='ready' AND revoked_at IS NULL`,
		route.ID, p.SessionID, b.BindingID).Scan(&original); err != nil {
		t.Fatal("expected restored ready route", err)
	}
	check := func() {
		t.Helper()
		var ok bool
		err := target.QueryRowContext(ctx, `SELECT
 (SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id=$1)
 AND (SELECT count(*)=1 AND bool_and(id=$2 AND revoked_at IS NOT NULL AND expires_at>clock_timestamp())
      FROM preview_browser_sessions WHERE preview_id=$3)
 AND (SELECT count(*)=2 AND count(*) FILTER(WHERE session_id=$2 AND consumed_at IS NOT NULL)=1
      AND count(*) FILTER(WHERE token_hash=$4 AND session_id IS NULL AND consumed_at IS NULL AND expires_at>clock_timestamp())=1
      FROM preview_tickets WHERE preview_id=$3)
 AND (SELECT to_jsonb(r)::text=$5 FROM preview_routes r WHERE id=$3)
 AND NOT EXISTS(SELECT FROM preview_attachments WHERE preview_id=$3)`, p.SessionID, browser.ID, route.ID, hash, original).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("expected unchanged route, fenced sessions and a live unused ticket", err)
		}
	}
	check()
	authority.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
		t.Fatal("restored credentials reached operator")
		return customerApproval{}, nil, nil
	}
	management := CustomerPreview{store: restored, authority: authority, proof: proof}
	fresh := terminalTestPrincipal(t, target, ctx, "operator")
	for _, principal := range []auth.Principal{p, fresh} {
		if got, err := management.GetPreview(ctx, principal, execProject, start.MachineID, route.ID); !errors.Is(err, ErrUnauthorized) || got != (PreviewRoute{}) {
			t.Fatal("management read after restore", err)
		}
		check()
		if got, err := management.RevokePreview(ctx, principal, execProject, start.MachineID, route.ID); !errors.Is(err, ErrUnauthorized) || got != (PreviewRoute{}) {
			t.Fatal("management revocation after restore", err)
		}
		check()
		if got, err := restored.issueCustomerPreviewTicket(ctx, principal, execProject, start.MachineID, route.ID, authority, proof); !errors.Is(err, ErrUnauthorized) || got != (PreviewTicket{}) {
			t.Fatal("ticket issuance after restore", err)
		}
	}
	for _, ticket := range []PreviewTicket{used, unused} {
		if got, err := restored.consumeCustomerPreviewTicket(ctx, ticket.Token, host, authority, proof); !errors.Is(err, ErrUnauthorized) || got != (PreviewSession{}) {
			t.Fatal("ticket redemption after restore", err)
		}
	}
	admit := func(string, string, string) (func(), error) {
		t.Fatal("restored session reached admission")
		return nil, nil
	}
	if got, err := restored.attachCustomerPreview(ctx, browser.Token, host, admit, authority, proof); !errors.Is(err, ErrUnauthorized) || got != (PreviewAttachment{}) {
		t.Fatal("browser attachment after restore", err)
	}
	check()
}
