//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
)

func TestCustomerTicketRecheck(t *testing.T) {
	for _, stage := range []string{"issue", "redeem"} {
		t.Run(stage, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
			proof := customerRouteProof{a, b, receipt}
			r, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "ticket", 8080, authority, a, b, receipt)
			if err != nil || replay {
				t.Fatal("create customer route", err)
			}
			d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, r.ID, authority, proof)
			if err != nil {
				t.Fatal("authorize discovery", err)
			}
			if ready, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof); err != nil || ready.Phase != "ready" {
				t.Fatal("complete discovery", err)
			}

			redeem := stage == "redeem"
			var ticket PreviewTicket
			if redeem {
				ticket, err = s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, r.ID, authority, proof)
				if err != nil || ticket.Token == "" || ticket.ExpectedHost != r.ExpectedHost {
					t.Fatal("issue customer ticket", err)
				}
			}

			// Compare complete rows so even consuming the ticket without
			// creating a browser session would fail the check.
			snapshot := func() string {
				t.Helper()
				var state string
				err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(to_jsonb(r),
 (SELECT jsonb_agg(t ORDER BY t.token_hash) FROM preview_tickets t WHERE t.preview_id=r.id),
 (SELECT jsonb_agg(s ORDER BY s.id) FROM preview_browser_sessions s WHERE s.preview_id=r.id))::text
 FROM preview_routes r WHERE r.id=$1 AND r.phase='ready' AND r.customer_binding_id=$2`, r.ID, b.BindingID).Scan(&state)
				if err != nil {
					t.Fatal(err)
				}
				return state
			}
			before := snapshot()
			unchanged := func() {
				t.Helper()
				if snapshot() != before {
					t.Fatal("refusal changed route, tickets or browser sessions")
				}
			}

			db.SetMaxOpenConns(1)
			attempt := authority
			attempt.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
				t.Fatal("operator consulted before checking caller or ticket host")
				return customerApproval{}, nil, ErrConflict
			}
			if redeem {
				got, err := s.consumeCustomerPreviewTicket(ctx, ticket.Token, "wrong.apps.example.org", attempt, proof)
				if !errors.Is(err, ErrUnauthorized) || got != (PreviewSession{}) {
					t.Fatal("wrong ticket host", err)
				}
			} else {
				outsider := terminalTestPrincipal(t, db, ctx, "foreign")
				got, err := s.issueCustomerPreviewTicket(ctx, outsider, execProject, start.MachineID, r.ID, attempt, proof)
				if !errors.Is(err, ErrUnauthorized) || got != (PreviewTicket{}) {
					t.Fatal("foreign ticket request", err)
				}
			}
			unchanged()

			// Withdraw through the same single-connection pool while the
			// caller is waiting for a genuine operator signature.
			fetched := false
			attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				if fetched || db.Stats().InUse != 0 {
					t.Fatal("repeated Fetch or SQL connection held during operator I/O")
				}
				fetched = true
				decision, sig, err := authority.Fetch(check, nonce)
				if err != nil || len(sig) == 0 {
					t.Fatal("operator approval", err)
				}
				withdraw()
				if check.Err() != nil {
					t.Fatal("withdrawal exceeded the approval deadline", check.Err())
				}
				return decision, sig, nil
			}
			if redeem {
				got, err := s.consumeCustomerPreviewTicket(ctx, ticket.Token, r.ExpectedHost, attempt, proof)
				if !errors.Is(err, ErrConflict) || got != (PreviewSession{}) {
					t.Fatal("redemption after withdrawal", err)
				}
			} else {
				got, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, r.ID, attempt, proof)
				if !errors.Is(err, ErrConflict) || got != (PreviewTicket{}) {
					t.Fatal("issue after withdrawal", err)
				}
			}
			if !fetched {
				t.Fatal("ticket operation refused before withdrawal")
			}
			unchanged()
		})
	}
}
