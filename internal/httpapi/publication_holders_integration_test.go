//go:build integration

package httpapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// SNP-06/SNP-13 S1: the holder routes are administrator only, answer typed
// refusals as 409 with the reason, accept only the node filter as a query,
// and the node's collection-next accepts an optional credential_role that is
// recorded as evidence only.
func TestPublicationCredentialHolderRoutes(t *testing.T) {
	f := newAuthzFixture(t)
	call := func(method, path, body, session string) authzResult {
		q := authzRequest{method: method, path: path, body: body, session: session}
		if method != "GET" {
			q.origin, q.contentType, q.csrf = authzOrigin, "application/json", auth.CSRF(session)
		}
		return f.do(t, q)
	}
	admin, owner := f.admin.token, f.owner.token
	backend := machines.PublicationBackend{ID: "lab", ConfigSHA256: strings.Repeat("a", 64), Scope: "local"}
	// Unconfigured first; the fixture's own destination is replaced below.
	f.h.publicationBackend = machines.PublicationBackend{}
	explicit := `{"node_id":"node-a","role":"publisher","backend":{"id":"other","config_sha256":"` + strings.Repeat("b", 64) + `","scope":"local"}}`
	for _, c := range []struct {
		method, path, body, session string
		status                      int
		want                        string
	}{
		{"GET", "/v1/publication-credential-holders", "", owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector"}`, owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/publication-credential-holders/revoke", `{"holder_id":"` + strings.Repeat("1", 32) + `"}`, owner, 403, `{"error":"unauthorized"}`},
		{"GET", "/v1/publication-credential-holders", "", admin, 200, `{"holders":[],"truncated":false}`},
		{"GET", "/v1/publication-credential-holders?node=node-a", "", admin, 200, `{"holders":[],"truncated":false}`},
		{"GET", "/v1/publication-credential-holders?node=", "", admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders?pool=lab", "", admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders?node=a&node=b", "", admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders/revoke?node=a", "", admin, 400, `{"error":"query_not_supported"}`},
		// The query exception is the listing alone: not a POST to the same
		// path, not a near path, not another route, and a non-administrator
		// with a valid filter learns nothing.
		{"GET", "/v1/publication-credential-holders?node=node-a", "", owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/publication-credential-holders?node=node-a", `{"node_id":"node-a","role":"collector"}`, admin, 400, `{"error":"query_not_supported"}`},
		{"POST", "/v1/publication-credential-holders/revoke?node=a", `{"holder_id":"` + strings.Repeat("1", 32) + `"}`, admin, 400, `{"error":"query_not_supported"}`},
		{"GET", "/v1/publication-credential-holders/?node=a", "", admin, 400, `{"error":"query_not_supported"}`},
		{"GET", "/v1/nodes/node-a?node=a", "", admin, 400, `{"error":"query_not_supported"}`},
		{"GET", "/v1/projects/project/machines?node=a", "", owner, 400, `{"error":"query_not_supported"}`},
		{"POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector"}`, admin, 409, `{"error":"publication_backend_unconfigured"}`},
		{"POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"owner"}`, admin, 400, `{"error":"invalid_request"}`},
		{"POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector","credential":"x"}`, admin, 400, `{"error":"invalid_request"}`},
		{"POST", "/v1/publication-credential-holders/revoke", `{"holder_id":"` + strings.Repeat("1", 32) + `"}`, admin, 409, `{"error":"holder_not_found"}`},
		{"POST", "/v1/publication-credential-holders/revoke", `{}`, admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders/revoke", "", admin, 405, ""},
		{"DELETE", "/v1/publication-credential-holders", `{}`, admin, 405, ""},
		{"POST", "/v1/publication-credential-holders/x/revoke", `{}`, admin, 404, ""},
	} {
		got := call(c.method, c.path, c.body, c.session)
		if got.status != c.status || (c.want != "" && strings.TrimSpace(got.body) != c.want) {
			t.Errorf("%s %s as %s: %s, want %d %s", c.method, c.path, map[string]string{admin: "admin", owner: "owner"}[c.session], got, c.status, c.want)
		}
	}
	// With a configured destination, a grant without a backend names it.
	f.h.publicationBackend = backend
	f.h.publicationBackend.Enabled = true
	var granted struct {
		Holder   machines.PublicationCredentialHolder `json:"holder"`
		Replayed bool                                 `json:"replayed"`
	}
	decodeInto := func(r authzResult) {
		t.Helper()
		granted.Holder, granted.Replayed = machines.PublicationCredentialHolder{}, false
		if r.status != 200 || json.Unmarshal([]byte(r.body), &granted) != nil {
			t.Fatal(r)
		}
	}
	decodeInto(call("POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector"}`, admin))
	if granted.Replayed || granted.Holder.Backend.ID != "lab" || granted.Holder.Role != "collector" || granted.Holder.ReportStatus != machines.HolderReportNotReporting {
		t.Fatalf("grant %+v", granted)
	}
	id := granted.Holder.ID
	decodeInto(call("POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector"}`, admin))
	if !granted.Replayed || granted.Holder.ID != id {
		t.Fatalf("repeated grant %+v", granted)
	}
	if got := call("POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"publisher"}`, admin); got.status != 409 || strings.TrimSpace(got.body) != `{"error":"holder_role_conflict"}` {
		t.Fatal("role conflict", got)
	}
	if got := call("POST", "/v1/publication-credential-holders", `{"node_id":"missing","role":"publisher"}`, admin); got.status != 409 || strings.TrimSpace(got.body) != `{"error":"node_unknown"}` {
		t.Fatal("unknown node", got)
	}
	decodeInto(call("POST", "/v1/publication-credential-holders", explicit, admin))
	if granted.Replayed || granted.Holder.Backend.ID != "other" || granted.Holder.Role != "publisher" {
		t.Fatalf("explicit backend %+v", granted)
	}

	// The node reports its role with collection-next. An unknown role, or a
	// role without an identity, is refused; no role keeps the REV_S3 body.
	node := func(body string) authzResult {
		return f.do(t, authzRequest{method: "POST", path: "/v1/nodes/publications/collection-next", body: body, contentType: "application/json", clientCert: f.nodeCert})
	}
	identity := `"backend":{"id":"lab","config_sha256":"` + strings.Repeat("a", 64) + `","scope":"local"}`
	for body, status := range map[string]int{
		`{` + identity + `,"paged":true,"credential_role":"owner"}`:     400,
		`{"paged":true,"credential_role":"collector"}`:                  400,
		`{` + identity + `,"paged":true,"credential_role":"publisher"}`: 200,
	} {
		if got := node(body); got.status != status {
			t.Errorf("collection-next %s: %s, want %d", body, got, status)
		}
	}
	var list machines.PublicationHolderList
	got := call("GET", "/v1/publication-credential-holders?node=node-a", "", admin)
	if json.Unmarshal([]byte(got.body), &list) != nil || len(list.Holders) != 2 {
		t.Fatal(got)
	}
	for _, h := range list.Holders {
		want := map[string]string{"lab": machines.HolderReportRoleMismatch, "other": machines.HolderReportIdentityMismatch}[h.Backend.ID]
		if h.ReportStatus != want || h.ReportedRole != "publisher" {
			t.Errorf("holder %s: %s reported %q, want %s", h.Backend.ID, h.ReportStatus, h.ReportedRole, want)
		}
	}
	if got = node(`{` + identity + `,"paged":true}`); got.status != 200 {
		t.Fatal(got)
	}
	if got = call("GET", "/v1/publication-credential-holders?node=node-a", "", admin); !strings.Contains(got.body, `"report_status":"role_unreported"`) {
		t.Fatal("unreported role", got)
	}

	decodeInto(call("POST", "/v1/publication-credential-holders/revoke", `{"holder_id":"`+id+`"}`, admin))
	if granted.Replayed || granted.Holder.RevokedAt == nil || granted.Holder.RevokedBy == "" {
		t.Fatalf("withdraw %+v", granted)
	}
	decodeInto(call("POST", "/v1/publication-credential-holders/revoke", `{"holder_id":"`+id+`"}`, admin))
	if !granted.Replayed {
		t.Fatal("repeated withdrawal")
	}
}

// SNP-06/SNP-13 S5: the rotation report is administrator-only. The listing
// accepts rotation_due=true (alone or with node), strictly; the rotated
// route refuses a node that is not revoked, marks a revoked node's row once
// and repeats as a replay.
func TestPublicationCredentialRotationRoutes(t *testing.T) {
	f := newAuthzFixture(t)
	call := func(method, path, body, session string) authzResult {
		q := authzRequest{method: method, path: path, body: body, session: session}
		if method != "GET" {
			q.origin, q.contentType, q.csrf = authzOrigin, "application/json", auth.CSRF(session)
		}
		return f.do(t, q)
	}
	admin, owner := f.admin.token, f.owner.token
	f.h.publicationBackend = machines.PublicationBackend{ID: "lab", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	var granted struct {
		Holder   machines.PublicationCredentialHolder `json:"holder"`
		Replayed bool                                 `json:"replayed"`
	}
	decodeInto := func(r authzResult) {
		t.Helper()
		granted.Holder, granted.Replayed = machines.PublicationCredentialHolder{}, false
		if r.status != 200 || json.Unmarshal([]byte(r.body), &granted) != nil {
			t.Fatal(r)
		}
	}
	decodeInto(call("POST", "/v1/publication-credential-holders", `{"node_id":"node-a","role":"collector"}`, admin))
	id := granted.Holder.ID
	if granted.Holder.RotationDue {
		t.Fatal("live node's row due")
	}
	rotated := `{"holder_id":"` + id + `"}`
	for _, c := range []struct {
		method, path, body, session string
		status                      int
		want                        string
	}{
		{"GET", "/v1/publication-credential-holders?rotation_due=true", "", owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/publication-credential-holders/rotated", rotated, owner, 403, `{"error":"unauthorized"}`},
		{"GET", "/v1/publication-credential-holders?rotation_due=true", "", admin, 200, `{"holders":[],"truncated":false}`},
		{"GET", "/v1/publication-credential-holders?rotation_due=true&node=node-a", "", admin, 200, `{"holders":[],"truncated":false}`},
		{"GET", "/v1/publication-credential-holders?rotation_due=false", "", admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders?rotation_due=1", "", admin, 400, `{"error":"invalid_request"}`},
		{"GET", "/v1/publication-credential-holders/rotated?rotation_due=true", "", admin, 400, `{"error":"query_not_supported"}`},
		{"POST", "/v1/publication-credential-holders/rotated?rotation_due=true", rotated, admin, 400, `{"error":"query_not_supported"}`},
		{"GET", "/v1/publication-credential-holders/rotated", "", admin, 405, ""},
		{"POST", "/v1/publication-credential-holders/rotated", `{}`, admin, 400, `{"error":"invalid_request"}`},
		{"POST", "/v1/publication-credential-holders/rotated", `{"holder_id":"` + strings.Repeat("f", 32) + `"}`, admin, 409, `{"error":"holder_not_found"}`},
		{"POST", "/v1/publication-credential-holders/rotated", rotated, admin, 409, `{"error":"node_not_revoked"}`},
	} {
		got := call(c.method, c.path, c.body, c.session)
		if got.status != c.status || (c.want != "" && strings.TrimSpace(got.body) != c.want) {
			t.Errorf("%s %s: %s, want %d %s", c.method, c.path, got, c.status, c.want)
		}
	}
	if _, e := f.db.ExecContext(f.ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	var list machines.PublicationHolderList
	got := call("GET", "/v1/publication-credential-holders?rotation_due=true", "", admin)
	if got.status != 200 || json.Unmarshal([]byte(got.body), &list) != nil || len(list.Holders) != 1 || list.Holders[0].ID != id || !list.Holders[0].RotationDue {
		t.Fatal("rotation due listing", got)
	}
	decodeInto(call("POST", "/v1/publication-credential-holders/rotated", rotated, admin))
	if granted.Replayed || granted.Holder.RotatedAt == nil || granted.Holder.RotatedBy != f.admin.id || granted.Holder.RotationDue {
		t.Fatalf("rotated %+v", granted)
	}
	decodeInto(call("POST", "/v1/publication-credential-holders/rotated", rotated, admin))
	if !granted.Replayed {
		t.Fatal("repeated rotated")
	}
	if got = call("GET", "/v1/publication-credential-holders?rotation_due=true", "", admin); strings.TrimSpace(got.body) != `{"holders":[],"truncated":false}` {
		t.Fatal("rotated row still due", got)
	}
}
