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
	backup := customerArchive(t, 3)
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
		if err := conn.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM preview_routes r WHERE project_id=$1 AND request_key=$2`, execProject, key).Scan(&row); err != nil {
			t.Fatal(err)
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
		refuse := func(principal auth.Principal, want error) {
			t.Helper()
			got, replayed, err := restored.createCustomerPreview(ctx, principal, execProject, start.MachineID, key, 8080, checked, a, b, receipt)
			if !errors.Is(err, want) || replayed || got != (PreviewRoute{}) {
				t.Fatal("restored replay", withdrawn, want, err)
			}
		}
		refuse(p, ErrUnauthorized)
		refuse(terminalTestPrincipal(t, target, ctx, "operator"), ErrConflict)
		if snapshot(target) != original {
			t.Fatal("refusal changed the restored route")
		}
	}
	check(before(), false)
	check(after(), true)
}
