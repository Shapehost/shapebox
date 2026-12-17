//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestCustomerAttachmentRecheck(t *testing.T) {
	for _, stage := range []string{"attach", "check", "renew", "authorize"} {
		t.Run(stage, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
			proof := customerRouteProof{a, b, receipt}
			route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "attachment", 8080, authority, a, b, receipt)
			if err != nil || replay {
				t.Fatal("customer route", err)
			}
			d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
			if err != nil {
				t.Fatal("discovery grant", err)
			}
			if _, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof); err != nil {
				t.Fatal("discovery result", err)
			}
			ticket, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
			if err != nil {
				t.Fatal("customer ticket", err)
			}
			host := route.ExpectedHost
			session, err := s.consumeCustomerPreviewTicket(ctx, ticket.Token, host, authority, proof)
			if err != nil {
				t.Fatal("customer session", err)
			}
			var attached PreviewAttachment
			if stage != "attach" {
				attached, err = s.attachCustomerPreview(ctx, session.Token, host, nil, authority, proof)
				if err != nil || attached.Identity.RouteID != route.ID {
					t.Fatal("initial attachment", err)
				}
			}

			// Include retained rows so an insert followed by revocation, a lease
			// extension or an accidental deletion cannot pass as a refusal.
			snapshot := func() string {
				t.Helper()
				var state string
				err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(to_jsonb(r),to_jsonb(s),
 (SELECT jsonb_agg(a ORDER BY a.id) FROM preview_attachments a WHERE a.preview_id=r.id))::text
 FROM preview_routes r JOIN preview_browser_sessions s ON s.preview_id=r.id
 WHERE r.id=$1 AND r.customer_binding_id=$2 AND s.id=$3`, route.ID, b.BindingID, session.ID).Scan(&state)
				if err != nil {
					t.Fatal(err)
				}
				return state
			}
			before := snapshot()
			db.SetMaxOpenConns(1)
			fetched := false
			attempt := authority
			attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				if fetched || db.Stats().InUse != 0 {
					t.Fatal("repeated Fetch or SQL connection held during operator I/O")
				}
				fetched = true
				decision, sig, err := authority.Fetch(check, nonce)
				if err != nil || len(sig) == 0 {
					t.Fatal("operator approval", err)
				}
				// Commit withdrawal before delivering the genuine decision.
				withdraw()
				if check.Err() != nil {
					t.Fatal("withdrawal exceeded the approval deadline", check.Err())
				}
				return decision, sig, nil
			}

			switch stage {
			case "attach":
				admit := func(string, string, string) (func(), error) {
					t.Fatal("admitted a withdrawn customer route")
					return nil, ErrConflict
				}
				got, err := s.attachCustomerPreview(ctx, session.Token, host, admit, attempt, proof)
				if !errors.Is(err, ErrConflict) || got != (PreviewAttachment{}) {
					t.Fatal("attachment after withdrawal", err)
				}
			case "check", "renew":
				got, err := s.customerPreviewAttachment(ctx, session.Token, host, attached.Identity.AttachmentID, stage == "renew", attempt, proof)
				if !errors.Is(err, ErrConflict) || got != (PreviewAttachment{}) {
					t.Fatal("attachment lease after withdrawal", err)
				}
			case "authorize":
				q := guestpreview.Request{Version: 1, Action: "renew", Identity: attached.Identity, ExpiresAt: attached.ExpiresAt}
				got, err := s.authorizeCustomerPreviewRequest(ctx, session.Token, host, q, attempt, proof)
				if !errors.Is(err, ErrConflict) || got != (executiongrant.Grant{}) {
					t.Fatal("request authorization after withdrawal", err)
				}
			}
			if !fetched {
				t.Fatal("operation refused before withdrawal")
			}
			if snapshot() != before {
				t.Fatal("refusal changed the route, browser session or attachments")
			}
		})
	}
}
