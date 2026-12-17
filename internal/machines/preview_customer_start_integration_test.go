//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerStart(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	policy, err := previeworigin.New(a.Dashboard, a.Origin)
	if err != nil {
		t.Fatal(err)
	}
	const key = "start"
	host, err := policy.RouteHost(execProject, c.MachineID, key)
	if err != nil {
		t.Fatal(err)
	}

	// Resolve once per request. Wake and route creation must each obtain a
	// fresh signature, including on an exact replay.
	db.SetMaxOpenConns(1)
	seen := make(map[[32]byte]bool)
	start := func(requestKey string, withdrawAtCreation bool) (customerStart, error) {
		t.Helper()
		resolutions, approvals := 0, 0
		resolve := func(_ context.Context, project string) (customerAuthority, customerRouteProof, error) {
			resolutions++
			if project != execProject || resolutions != 1 || db.Stats().InUse != 0 {
				t.Fatal("unexpected customer lookup", resolutions)
			}
			attempt := authority
			attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				if seen[nonce] || nonce == ([32]byte{}) || db.Stats().InUse != 0 {
					t.Fatal("reused challenge or connection held during approval")
				}
				seen[nonce] = true
				decision, sig, err := authority.Fetch(check, nonce)
				if err != nil || len(sig) == 0 {
					t.Fatal("operator approval", err)
				}
				approvals++
				if withdrawAtCreation && approvals == 2 {
					withdraw()
				}
				return decision, sig, nil
			}
			return attempt, customerRouteProof{a, b, receipt}, nil
		}
		got, err := s.startCustomerPreview(ctx, p, execProject, c.MachineID, requestKey, 8080, resolve)
		if resolutions != 1 || approvals != 2 {
			t.Fatal("resolution and approval counts", resolutions, approvals, err)
		}
		return got, err
	}
	first, err := start(key, false)
	if err != nil || first.Wake.Status != "running" || first.Replay || first.Route.Phase != "pending_discovery" ||
		first.Route.ID == "" || first.Route.ExpectedHost != host || first.Origin != "https://"+host ||
		first.Route.Discovery.Runtime != previewRuntime(execProject, c) || first.Route.Discovery.Port != 8080 {
		t.Fatal("unexpected customer start", err)
	}
	again, err := start(key, false)
	if err != nil || again.Wake.Status != "running" || !again.Replay || again.Route != first.Route || again.Origin != first.Origin {
		t.Fatal("customer start replay changed", err)
	}
	got, err := start("withdrawn", true)
	if !errors.Is(err, ErrConflict) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("customer start after withdrawal", err)
	}
	var total, original int
	err = db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE id=$2 AND request_key=$3 AND customer_binding_id=$4 AND expected_host=$5)
 FROM preview_routes WHERE project_id=$1`, execProject, first.Route.ID, key, b.BindingID, host).Scan(&total, &original)
	if err != nil || total != 1 || original != 1 {
		t.Fatal("expected only the original route", total, original, err)
	}
}
