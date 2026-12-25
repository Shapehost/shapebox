//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestCustomerDiscoveryRecheck(t *testing.T) {
	for _, stage := range []string{"grant", "completion"} {
		t.Run(stage, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
			proof := customerRouteProof{a, b, receipt}
			route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "discovery", 8080, authority, a, b, receipt)
			if err != nil || replay || route.Phase != "pending_discovery" {
				t.Fatal("create customer route", err)
			}
			complete := stage == "completion"
			d := route.Discovery
			if complete {
				got, grant, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
				if err != nil || got != d || grant.Signature == "" {
					t.Fatal("initial discovery grant", err)
				}
			}

			// A refused grant must not mark the route authorized. A refused
			// result must preserve the prior authorization without publishing it.
			snapshot := func() string {
				t.Helper()
				var row string
				if err := db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM preview_routes r
 WHERE id=$1 AND phase='pending_discovery' AND discovery_result IS NULL
 AND (discovery_authorized_at IS NOT NULL)=$2 AND customer_binding_id=$3`, route.ID, complete, b.BindingID).Scan(&row); err != nil {
					t.Fatal("unexpected pending route state", err)
				}
				return row
			}
			before := snapshot()
			unchanged := func() {
				t.Helper()
				if snapshot() != before {
					t.Fatal("refusal changed the customer route")
				}
			}
			db.SetMaxOpenConns(1)
			attempt := authority
			attempt.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
				t.Fatal("consulted operator before checking caller and proof")
				return customerApproval{}, nil, ErrConflict
			}
			if complete {
				got, err := s.completeCustomerPreviewDiscovery(ctx, nil, previewResult(d), attempt, proof)
				if !errors.Is(err, ErrUnauthorized) || got != (PreviewRoute{}) {
					t.Fatal("missing node certificate", err)
				}
				unchanged()
			} else {
				outsider := terminalTestPrincipal(t, db, ctx, "foreign")
				got, grant, err := s.customerPreviewDiscovery(ctx, outsider, execProject, start.MachineID, route.ID, attempt, proof)
				if !errors.Is(err, ErrUnauthorized) || got != (guestpreview.Discovery{}) || grant != (executiongrant.Grant{}) {
					t.Fatal("foreign discovery request", err)
				}
				unchanged()
			}

			refuse := func(pin customerRouteProof) {
				t.Helper()
				if complete {
					got, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), attempt, pin)
					if !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
						t.Fatal("discovery result refusal", err)
					}
				} else {
					got, grant, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, attempt, pin)
					if !errors.Is(err, ErrConflict) || got != (guestpreview.Discovery{}) || grant != (executiongrant.Grant{}) {
						t.Fatal("discovery grant refusal", err)
					}
				}
				unchanged()
			}
			wrong := proof
			wrong.receipt[0] ^= 1
			refuse(wrong)

			// Move the deadline inside each UPDATE without relying on sleeps.
			_, err = db.ExecContext(ctx, `CREATE FUNCTION expire_discovery() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN NEW.discovery_expires_at := clock_timestamp(); RETURN NEW; END $$;
 CREATE TRIGGER expire_discovery BEFORE UPDATE ON preview_routes
 FOR EACH ROW EXECUTE FUNCTION expire_discovery()`)
			if err != nil {
				t.Fatal(err)
			}
			attempt = authority
			refuse(proof)
			if _, err = db.ExecContext(ctx, `DROP TRIGGER expire_discovery ON preview_routes; DROP FUNCTION expire_discovery()`); err != nil {
				t.Fatal(err)
			}

			// Return a genuine signature only after withdrawal has committed
			// through the same single-connection pool.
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
			refuse(proof)
			if !fetched {
				t.Fatal("discovery refused before withdrawal")
			}
		})
	}
}
