//go:build integration

package httpapi

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

// SEC-07 S4 at the HTTP layer: with the audit chain head held past the lock
// timeout, the publication delete and delete-revoke routes answer the
// retryable 503 temporarily_unavailable and commit nothing. The browser
// keeps its key, so the retry commits once and a further retry is a replay.
// Each action has exactly one event, naming the owner's session.
func TestPublicationRetentionRoutesFailClosedOnHeldHead(t *testing.T) {
	f := newAuthzFixture(t)
	const unavailable = `{"error":"temporarily_unavailable"}`
	publication := f.resources["publication"]
	// The fixture's publication is pending; a verified upload released by
	// its helper is the state a tombstone needs.
	if _, e := f.db.ExecContext(f.ctx, `UPDATE snapshot_publications SET state='released',dispatch_started_at=clock_timestamp() WHERE id=$1`, publication); e != nil {
		t.Fatal(e)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	ownerSession := sessionOf(t, f, f.owner.token)
	for _, c := range []struct {
		path, key, action, live string
	}{
		{"delete", "audit-busy-delete", "publication.tombstone", `SELECT count(*) FROM snapshot_publication_tombstones WHERE publication_id=$1`},
		{"delete-revoke", "audit-busy-undo", "publication.tombstone_revoke", `SELECT count(*) FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NOT NULL`},
	} {
		route := authzRoute{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/" + c.path, Class: authzProject, Body: `{"key":"` + c.key + `"}`, Resource: "publication"}
		q := f.request(route, f.real(route, ""), f.owner.token)
		if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(c.live, publication) != 0 || count(`SELECT count(*) FROM operations WHERE idempotency_key=$1`, c.key) != 0 {
			t.Fatal(c.path, "without its event", got)
		}
		if got := f.do(t, q); got.status != 202 || !strings.Contains(got.body, `"replayed":false`) {
			t.Fatal(c.path, "retry", got)
		}
		if got := f.do(t, q); got.status != 202 || !strings.Contains(got.body, `"replayed":true`) {
			t.Fatal(c.path, "replay", got)
		}
		if got := routeEvents(t, f, c.action, publication); len(got) != 1 || got[0] != (routeEvent{f.owner.id, "session", ownerSession, publication, false}) {
			t.Fatal(c.action, got)
		}
	}
	receipt, e := audit.VerifyDatabase(f.ctx, f.db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}

func TestPublicationReviewedUndoRoute(t *testing.T) {
	f := newAuthzFixture(t)
	publication := f.resources["publication"]
	if _, err := f.db.ExecContext(f.ctx, `UPDATE snapshot_publications SET state='released',dispatch_started_at=clock_timestamp() WHERE id=$1`, publication); err != nil {
		t.Fatal(err)
	}
	post := func(action, body string, status int) string {
		t.Helper()
		route := authzRoute{Method: "POST", Path: "/v1/projects/{project}/publications/{id}/" + action, Class: authzProject, Body: body, Resource: "publication"}
		got := f.do(t, f.request(route, f.real(route, ""), f.owner.token))
		if got.status != status {
			t.Fatalf("%s returned %d, want %d", action, got.status, status)
		}
		return got.body
	}
	live := func() string {
		t.Helper()
		var operation string
		if err := f.db.QueryRowContext(f.ctx, `SELECT operation_id FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, publication).Scan(&operation); err != nil {
			t.Fatal(err)
		}
		return operation
	}
	post("delete", `{"key":"delete-1"}`, 202)
	first := live()
	for _, bad := range []string{`null`, `""`, `"bad"`, `123`} {
		post("delete-revoke", `{"key":"invalid","tombstone_operation_id":`+bad+`}`, 400)
	}
	undo := `{"key":"undo-1","tombstone_operation_id":"` + first + `"}`
	post("delete", undo, 400)
	post("delete-revoke", undo, 202)
	post("delete", `{"key":"delete-2"}`, 202)
	second := live()
	post("delete-revoke", strings.Replace(undo, "undo-1", "late", 1), 409)
	post("delete-revoke", strings.Replace(undo, first, second, 1), 409)
	got := post("delete-revoke", undo, 202)
	if first == second || live() != second || !strings.Contains(got, `"replayed":true`) || !strings.Contains(got, `"operation_id":"`+first+`"`) {
		t.Fatal("retry did not preserve the reviewed deletion and its replacement")
	}
}
