//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerRouteIssue(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	policy, err := previeworigin.New(a.Dashboard, a.Origin)
	if err != nil {
		t.Fatal(err)
	}
	hostFor := func(key string) string {
		t.Helper()
		host, err := policy.RouteHost(execProject, start.MachineID, key)
		if err != nil {
			t.Fatal(err)
		}
		return host
	}
	issue := func(key string, port uint16) (PreviewRoute, bool, error) {
		return s.createCustomerPreview(ctx, p, execProject, start.MachineID, key, port, authority, a, b, receipt)
	}
	refuse := func(key string, port uint16) {
		t.Helper()
		got, replay, err := issue(key, port)
		if !errors.Is(err, ErrConflict) || replay || got != (PreviewRoute{}) {
			t.Fatal("expected customer route refusal", key, port, replay, err)
		}
	}

	const key = "customer"
	route, replay, err := issue(key, 8080)
	if err != nil || replay || route.ExpectedHost != hostFor(key) || route.Phase != "pending_discovery" ||
		route.Result != nil || route.RevokedAt != nil || route.Discovery.Target.Port != 8080 ||
		route.Discovery.Runtime != previewRuntime(execProject, start) || route.Discovery.RouteID != route.ID {
		t.Fatal("unexpected customer route", err)
	}
	var bound bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_routes r
 JOIN preview_customer_reservations b ON b.binding_id=r.customer_binding_id AND b.project_id=r.project_id
 JOIN preview_customer_proofs proof ON proof.binding_id=b.binding_id
 WHERE r.expires_at <= to_timestamp(proof.expires_at) AND r.discovery_expires_at <= to_timestamp(proof.expires_at)
 AND r.id=$1 AND r.project_id=$2 AND r.machine_id=$3 AND r.request_key=$4 AND r.expected_host=$5
 AND b.binding_id=$6 AND b.generation=$7 AND b.origin=$8)`,
		route.ID, execProject, start.MachineID, key, route.ExpectedHost, b.BindingID, b.Generation, a.Origin).Scan(&bound)
	if err != nil || !bound {
		t.Fatal("missing route reservation", err)
	}
	if same, replay, err := issue(key, 8080); err != nil || !replay || same != route {
		t.Fatal("customer route replay changed", err)
	}
	refuse(key, 8081)
	// A valid but unrelated discovery challenge must not replay even if
	// the request digest and immutable binding still match.
	if _, err := db.ExecContext(ctx, `UPDATE preview_routes SET discovery=jsonb_set(discovery,'{challenge_id}',to_jsonb(md5(discovery->>'challenge_id'))) WHERE id=$1`, route.ID); err != nil {
		t.Fatal(err)
	}
	refuse(key, 8080)
	if _, err := db.ExecContext(ctx, `UPDATE preview_routes SET discovery=jsonb_set(discovery,'{challenge_id}',to_jsonb($2::text)) WHERE id=$1`, route.ID, route.Discovery.ChallengeID); err != nil {
		t.Fatal(err)
	}
	if _, replay, err := issue(key, 8080); err != nil || !replay {
		t.Fatal("restored challenge", err)
	}

	// Hold the host and port fixed in both directions so the shared and
	// customer requests differ only in their authority.
	if got, replay, err := s.CreatePreview(ctx, p, execProject, start.MachineID, key, 8080, route.ExpectedHost); !errors.Is(err, ErrConflict) || replay || got != (PreviewRoute{}) {
		t.Fatal("customer route replayed as shared", err)
	}
	if _, replay, err := s.CreatePreview(ctx, p, execProject, start.MachineID, "shared", 8080, hostFor("shared")); err != nil || replay {
		t.Fatal("shared route setup", err)
	}
	refuse("shared", 8080)

	// Model completed discovery while the route and session are still live.
	result, err := json.Marshal(previewResult(route.Discovery))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE preview_routes SET phase='ready', discovery_result=$2,
 discovery_expires_at=created_at+interval '1 microsecond' WHERE id=$1`, route.ID, string(result)); err != nil {
		t.Fatal(err)
	}
	if got, replay, err := issue(key, 8080); err != nil || !replay || got.ID != route.ID || got.Phase != "ready" || got.Result == nil {
		t.Fatal("ready route replay after discovery", err)
	}
	if revoked, err := s.RevokePreview(ctx, p, execProject, start.MachineID, route.ID); err != nil || revoked.RevokedAt == nil {
		t.Fatal("customer route revocation", err)
	}
	refuse(key, 8080)

	// Use a second, live route so prior revocation cannot mask withdrawal.
	if _, replay, err := issue("live", 8080); err != nil || replay {
		t.Fatal("live customer route setup", err)
	}
	withdraw()
	refuse("live", 8080)
	refuse("new", 8080)
	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM preview_routes WHERE project_id=$1`, execProject).Scan(&count); err != nil || count != 3 {
		t.Fatal("unexpected persisted route count", count, err)
	}
}

func TestCustomerRouteCommitDeadline(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	// Shorten only discovery, then let the deadline pass inside COMMIT.
	_, err := db.ExecContext(ctx, `
 CREATE FUNCTION short_discovery() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  NEW.discovery_expires_at := clock_timestamp() + interval '250 milliseconds';
  RETURN NEW;
 END $$;
 CREATE TRIGGER shorten BEFORE INSERT ON preview_routes FOR EACH ROW EXECUTE FUNCTION short_discovery();
 CREATE FUNCTION slow_route_commit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_sleep_until(NEW.discovery_expires_at + interval '10 milliseconds');
  RETURN NULL;
 END $$;
 CREATE CONSTRAINT TRIGGER delay_route AFTER INSERT ON preview_routes
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_route_commit()`)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []string{"insert", "replay"} {
		got, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "late", 8080, authority, a, b, receipt)
		if !errors.Is(err, ErrConflict) || replay || got != (PreviewRoute{}) {
			t.Errorf("%s returned expired discovery: replay=%t err=%v", attempt, replay, err)
		}
		var expired bool
		err = db.QueryRowContext(ctx, `SELECT discovery_expires_at <= clock_timestamp()
 AND expires_at > clock_timestamp() AND phase='pending_discovery'
 FROM preview_routes WHERE project_id=$1 AND request_key='late'`, execProject).Scan(&expired)
		if err != nil || !expired {
			t.Fatal("expected a committed route with expired discovery", err)
		}
	}
	var routeID string
	if err := db.QueryRowContext(ctx, "SELECT id FROM preview_routes WHERE project_id=$1 AND request_key='late'", execProject).Scan(&routeID); err != nil {
		t.Fatal(err)
	}
	customer := CustomerPreview{store: s, authority: authority, proof: customerRouteProof{a, b, receipt}}
	if got, err := customer.GetPreview(ctx, p, execProject, start.MachineID, routeID); !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
		t.Fatal("management returned expired pending discovery", err)
	}
	if revoked, err := customer.RevokePreview(ctx, p, execProject, start.MachineID, routeID); err != nil || revoked.RevokedAt == nil {
		t.Fatal("owner could not revoke expired pending discovery", err)
	}
}
