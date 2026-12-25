//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestCustomerDiscovery(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	create := func(key string) PreviewRoute {
		t.Helper()
		r, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, key, 8080, authority, a, b, receipt)
		if err != nil || replay {
			t.Fatal("customer route setup", err)
		}
		return r
	}
	discover := func(r PreviewRoute) (guestpreview.Discovery, executiongrant.Grant, error) {
		return s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, r.ID, authority, proof)
	}
	refuseGrant := func(r PreviewRoute) {
		t.Helper()
		d, g, err := discover(r)
		if !errors.Is(err, ErrConflict) || d != (guestpreview.Discovery{}) || g != (executiongrant.Grant{}) {
			t.Fatal("unexpected customer discovery grant", err)
		}
	}
	complete := func(result guestpreview.DiscoveryResult) (PreviewRoute, error) {
		return s.completeCustomerPreviewDiscovery(ctx, cert, result, authority, proof)
	}
	refuseResult := func(result guestpreview.DiscoveryResult) {
		t.Helper()
		if got, err := complete(result); !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
			t.Fatal("unexpected customer discovery completion", err)
		}
	}

	route := create("customer")
	if d, g, err := s.PreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID); !errors.Is(err, ErrConflict) || d != (guestpreview.Discovery{}) || g != (executiongrant.Grant{}) {
		t.Fatal("shared discovery granted a customer route", err)
	}
	refuseResult(previewResult(route.Discovery))
	shared, _, err := s.CreatePreview(ctx, p, execProject, start.MachineID, "shared", 8080, "shared.preview.test")
	if err != nil {
		t.Fatal(err)
	}
	refuseGrant(shared)
	sharedDiscovery, _, err := s.PreviewDiscovery(ctx, p, execProject, start.MachineID, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	refuseResult(previewResult(sharedDiscovery))

	// Make discovery expire before the usual 30-second grant lifetime.
	err = db.QueryRowContext(ctx, `UPDATE preview_routes SET discovery_expires_at=created_at+interval '20 seconds'
 WHERE id=$1 RETURNING discovery_expires_at`, route.ID).Scan(&route.DiscoveryExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	d, grant, err := discover(route)
	if err != nil || d != route.Discovery {
		t.Fatal("customer discovery", err)
	}
	key := s.signer.PublicKey()
	expiry := grant.Payload.ExpiresAt
	if executiongrant.VerifyPreviewDiscovery(key, grant, d, grant.Payload.IssuedAt) != nil ||
		!expiry.Equal(route.DiscoveryExpiresAt) || expiry.After(route.ExpiresAt) || expiry.After(p.ExpiresAt) ||
		executiongrant.VerifyPreviewDiscovery(key, grant, d, expiry) == nil {
		t.Fatal("invalid grant or discovery deadline")
	}
	result := previewResult(d)
	if got, err := s.CompletePreviewDiscovery(ctx, cert, result); !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
		t.Fatal("shared completion accepted customer grant", err)
	}
	wrong := d
	wrong.Port++
	refuseResult(previewResult(wrong))
	ready, err := complete(result)
	if err != nil || ready.ID != route.ID || ready.Phase != "ready" || ready.Result == nil || *ready.Result != result {
		t.Fatal("customer discovery did not become ready", err)
	}
	if again, err := complete(result); err != nil || !reflect.DeepEqual(again, ready) {
		t.Fatal("customer completion replay changed route", err)
	}
	changed := result
	changed.AgentEpoch = strings.Repeat("b", 32)
	refuseResult(changed)
	refuseGrant(ready)

	// A completed discovery no longer limits replay of the live route.
	if _, err := db.ExecContext(ctx, `UPDATE preview_routes SET discovery_expires_at=created_at+interval '1 microsecond' WHERE id=$1`, ready.ID); err != nil {
		t.Fatal(err)
	}
	if got, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "customer", 8080, authority, a, b, receipt); err != nil || !replay || got.ID != ready.ID || got.Phase != "ready" {
		t.Fatal("ready route replay after discovery", err)
	}

	customer := CustomerPreview{store: s, authority: authority, proof: proof}
	if got, err := customer.GetPreview(ctx, p, execProject, start.MachineID, ready.ID); err != nil || got.ID != ready.ID || got.Phase != "ready" {
		t.Fatal("management refused ready route after discovery", err)
	}

	// A pending grant and a completed result both lose authority on withdrawal.
	pending := create("pending")
	issued, _, err := discover(pending)
	if err != nil {
		t.Fatal(err)
	}
	withdraw()
	refuseGrant(pending)
	refuseResult(previewResult(issued))
	refuseResult(result)
	var untouched bool
	err = db.QueryRowContext(ctx, `SELECT phase='pending_discovery' AND discovery_result IS NULL
 FROM preview_routes WHERE id=$1`, pending.ID).Scan(&untouched)
	if err != nil || !untouched {
		t.Fatal("withdrawn discovery changed the pending route", err)
	}
}
