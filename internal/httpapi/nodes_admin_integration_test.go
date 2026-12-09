//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestAdminTicketCancellationAndNodePagination(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, bootstrap, time.Minute); err != nil {
		t.Fatal(err)
	}
	login, err := svc.RedeemBootstrap(ctx, bootstrap, "pages-admin@example.test", "long pagination password", "Lab")
	if err != nil {
		t.Fatal(err)
	}
	ca, key, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	cfg := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/test", TLSKeyFile: "/test"}
	handler, err := New(svc, cfg, enrollment.NewStore(db, issuer))
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	call := func(method, path string, body any, session bool) (int, map[string]any) {
		t.Helper()
		var reader *bytes.Reader
		if body != nil {
			data, e := json.Marshal(body)
			if e != nil {
				t.Fatal(e)
			}
			reader = bytes.NewReader(data)
		} else {
			reader = bytes.NewReader(nil)
		}
		r, e := http.NewRequestWithContext(ctx, method, origin+path, reader)
		if e != nil {
			t.Fatal(e)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
		}
		// Redemption is a node route: it must carry no browser headers.
		if method == "POST" && !strings.HasSuffix(path, "/redeem") {
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", login.CSRFToken)
		}
		if session {
			r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: login.SessionToken})
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		var out map[string]any
		if resp.StatusCode != 204 {
			if e = json.NewDecoder(resp.Body).Decode(&out); e != nil {
				t.Fatal(e)
			}
		}
		return resp.StatusCode, out
	}

	// Ticket cancellation.
	status, ticket := call("POST", "/v1/node-enrollments", map[string]any{"pool": "default", "key": "cancel-http", "ttl_seconds": 600}, true)
	if status != 200 || ticket["token"] == "" {
		t.Fatal("issue", status, ticket)
	}
	id := ticket["id"].(string)
	cancelPath := "/v1/node-enrollments/" + id + "/cancel"
	for _, bad := range []any{map[string]any{"reason": "because"}, map[string]any{"reason": "withdrawn", "extra": true}, map[string]any{}} {
		if status, out := call("POST", cancelPath, bad, true); status != 400 || out["error"] != "invalid_request" {
			t.Fatal("invalid cancellation accepted", bad, status, out)
		}
	}
	if status, _ := call("POST", cancelPath, map[string]any{"reason": "withdrawn"}, false); status != 401 {
		t.Fatal("cancellation without session", status)
	}
	if status, _ := call("GET", cancelPath, nil, true); status != 405 {
		t.Fatal("cancellation by GET", status)
	}
	if status, _ := call("POST", "/v1/node-enrollments/"+id+"/cancel/x", map[string]any{"reason": "withdrawn"}, true); status != 404 {
		t.Fatal("malformed cancellation path", status)
	}
	status, cancelled := call("POST", cancelPath, map[string]any{"reason": "issuance_reply_lost"}, true)
	if status != 200 || cancelled["ticket_id"] != id || cancelled["reason"] != "issuance_reply_lost" || cancelled["replayed"] != false || cancelled["token"] != nil {
		t.Fatal("cancel", status, cancelled)
	}
	status, replay := call("POST", cancelPath, map[string]any{"reason": "issuance_reply_lost"}, true)
	if status != 200 || replay["replayed"] != true || replay["cancelled_at"] != cancelled["cancelled_at"] {
		t.Fatal("replay", status, replay)
	}
	if status, out := call("POST", cancelPath, map[string]any{"reason": "compromised"}, true); status != 409 || out["error"] != "conflict" {
		t.Fatal("reason change", status, out)
	}
	csr := func() string {
		_, request, e := nodepki.GenerateAgentCSR()
		if e != nil {
			t.Fatal(e)
		}
		return string(request)
	}
	if status, out := call("POST", "/v1/node-enrollments/redeem", map[string]string{"token": ticket["token"].(string), "csr_pem": csr()}, false); status != 409 || out["error"] != "unavailable" {
		t.Fatal("cancelled ticket redeemed", status, out)
	}

	// Node pagination above the legacy bound.
	const total = 1205
	if _, err = db.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
SELECT lpad(to_hex(g),32,'0'),'pool','Validating',g::text,sha256(convert_to(g::text,'UTF8')),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour' FROM generate_series(1,$1::int) g`, total); err != nil {
		t.Fatal(err)
	}
	if status, out := call("GET", "/v1/nodes", nil, true); status != 409 || out["error"] != "unavailable" {
		t.Fatal("legacy listing above the bound", status, out)
	}
	seen := map[string]bool{}
	after, pages := "", 0
	for {
		path := "/v1/nodes?limit=500"
		if after != "" {
			path += "&after=" + after
		}
		status, page := call("GET", path, nil, true)
		if status != 200 {
			t.Fatal("page", status, page)
		}
		pages++
		for _, n := range page["nodes"].([]any) {
			nodeID := n.(map[string]any)["id"].(string)
			if seen[nodeID] {
				t.Fatal("duplicate node across pages", nodeID)
			}
			seen[nodeID] = true
		}
		next, ok := page["next_after"].(string)
		if !ok {
			break
		}
		after = next
	}
	if len(seen) != total || pages != 3 {
		t.Fatalf("paged %d nodes in %d pages", len(seen), pages)
	}
	for _, query := range []string{"?", "?limit=0", "?limit=1001", "?limit=01", "?limit=+5", "?limit=5&limit=6", "?limit=5&other=1", "?after=" + after, "?limit=5&after=", "?limit=5&after=bad%20cursor", "?limit=5&after=a&after=b", "?limit=5;after=a"} {
		status, out := call("GET", "/v1/nodes"+query, nil, true)
		if status != 400 || (out["error"] != "invalid_request" && out["error"] != "query_not_supported") {
			t.Fatal("malformed page query accepted", query, status, out)
		}
	}
	if status, _ := call("GET", "/v1/nodes?limit=5", nil, false); status != 401 {
		t.Fatal("paged listing without session", status)
	}
	if status, out := call("GET", "/v1/projects?limit=5", nil, true); status != 400 || out["error"] != "query_not_supported" {
		t.Fatal("query accepted on another route", status, out)
	}
	if status, out := call("GET", "/v1/nodes/"+after+"/maintenance-plan?limit=5", nil, true); status != 400 || out["error"] != "query_not_supported" {
		t.Fatal("query accepted on a node sub-route", status, out)
	}
}
