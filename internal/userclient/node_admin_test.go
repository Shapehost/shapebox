package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNodeInventoryFollowsCursorAcrossPages(t *testing.T) {
	const total = 250
	ids := make([]string, total)
	for i := range ids {
		ids[i] = fmt.Sprintf("%032x", i+1)
	}
	var queries []string
	badCursor := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/nodes" || r.Method != "GET" {
			t.Error("unexpected request", r.Method, r.URL.Path)
		}
		queries = append(queries, r.URL.RawQuery)
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		after := q.Get("after")
		start := 0
		for start < total && ids[start] <= after {
			start++
		}
		end := min(start+limit, total)
		nodes := []map[string]any{}
		for _, id := range ids[start:end] {
			nodes = append(nodes, map[string]any{"id": id, "pool": "lab"})
		}
		page := map[string]any{"nodes": nodes}
		if end < total {
			page["next_after"] = ids[end-1]
			if badCursor && after != "" {
				page["next_after"] = after
			}
		}
		json.NewEncoder(w).Encode(page)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	raw, e := c.OperatorInventory(context.Background(), "nodes")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Nodes []struct {
			ID string `json:"id"`
		} `json:"nodes"`
	}
	if e = json.Unmarshal(raw, &doc); e != nil || len(doc.Nodes) != total || doc.Nodes[0].ID != ids[0] || doc.Nodes[total-1].ID != ids[total-1] {
		t.Fatalf("aggregated inventory: %d nodes, %v", len(doc.Nodes), e)
	}
	if len(queries) != 3 || queries[0] != "limit=100" || queries[1] != "after="+ids[99]+"&limit=100" {
		t.Fatalf("unexpected page queries %q", queries)
	}
	page, e := c.NodesPage(context.Background(), ids[9], 5)
	if e != nil || !strings.Contains(string(page), ids[10]) || !strings.Contains(string(page), `"next_after":"`+ids[14]+`"`) {
		t.Fatalf("single page %s %v", page, e)
	}
	before := len(queries)
	for _, c2 := range []struct {
		after string
		limit int
	}{{"", 0}, {"", 1001}, {"../x", 5}} {
		if _, e = c.NodesPage(context.Background(), c2.after, c2.limit); e == nil {
			t.Fatal("invalid page request accepted", c2)
		}
	}
	if len(queries) != before {
		t.Fatal("invalid page request reached the server")
	}
	badCursor = true
	if _, e = c.OperatorInventory(context.Background(), "nodes"); e == nil {
		t.Fatal("non-advancing cursor accepted")
	}
}

func TestNodeInventoryRejectsInvalidContinuation(t *testing.T) {
	const first = `{"nodes":[{"id":"a1"}],"next_after":"a1"}`
	for name, next := range map[string]string{
		"skipped IDs":        `{"nodes":[{"id":"a2"}],"next_after":"a4"}`,
		"early cursor":       `{"nodes":[{"id":"a2"},{"id":"a3"}],"next_after":"a2"}`,
		"empty continuation": `{"nodes":[],"next_after":"a2"}`,
		"null cursor":        `{"nodes":[{"id":"a2"}],"next_after":null}`,
		"duplicate cursor":   `{"nodes":[{"id":"a2"}],"next_after":"a2","NEXT_AFTER":""}`,
		"duplicate rows":     `{"nodes":[{"id":"a2"},{"id":"a2"}]}`,
		"prior row":          `{"nodes":[{"id":"a1"}]}`,
		"unordered rows":     `{"nodes":[{"id":"a3"},{"id":"a2"}]}`,
		"missing ID":         `{"nodes":[{}]}`,
		"invalid ID":         `{"nodes":[{"id":"a/2"}]}`,
		"duplicate ID field": `{"nodes":[{"id":"a1","ID":"a2"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				switch r.URL.Query().Get("after") {
				case "":
					fmt.Fprint(w, first)
				case "a1":
					fmt.Fprint(w, next)
				default:
					t.Error("followed invalid continuation")
					fmt.Fprint(w, `{"nodes":[]}`)
				}
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			defer c.Close()
			if err := c.Login(t.Context(), "admin@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			if raw, err := c.NodesPage(t.Context(), "a1", 2); err == nil || raw != nil {
				t.Fatal("returned an invalid page")
			}
			if raw, err := c.OperatorInventory(t.Context(), "nodes"); err == nil || raw != nil {
				t.Fatal("returned a partial or invalid inventory")
			}
		})
	}
}

func TestNodeInventoryPreservesCapabilityKeys(t *testing.T) {
	const row = `{"id":"node_1-a","capabilities":{"CPU":1,"cpu":2}}`
	const final = `{"nodes":[` + row + `],"next_after":""}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		fmt.Fprint(w, final)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if err := c.Login(t.Context(), "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	if raw, err := c.NodesPage(t.Context(), "", 1); err != nil || string(raw) != final {
		t.Fatal("changed node page", err)
	}
	if raw, err := c.OperatorInventory(t.Context(), "nodes"); err != nil || string(raw) != `{"nodes":[`+row+`]}` {
		t.Fatal("changed aggregate", err)
	}
}

func TestRevokeNodeAndCancelEnrollmentUseAdministratorAPI(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(body)})
		if r.Header.Get("X-CSRF-Token") != "secret-csrf" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("mutation without CSRF/JSON")
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/cancel"):
			var in map[string]string
			json.Unmarshal(body, &in)
			id := strings.Split(r.URL.Path, "/")[3]
			if id == strings.Repeat("e", 32) {
				w.WriteHeader(409)
				w.Write([]byte(`{"error":"conflict"}`))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"ticket_id": id, "reason": in["reason"], "replayed": false})
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	node := strings.Repeat("a", 32)
	raw, e := c.RevokeNode(context.Background(), node)
	if e != nil || string(raw) != `{"node_id":"`+node+`","revoked":true}` {
		t.Fatal(string(raw), e)
	}
	ticket := strings.Repeat("b", 32)
	raw, e = c.CancelEnrollment(context.Background(), ticket, "issuance_reply_lost")
	if e != nil || !strings.Contains(string(raw), `"ticket_id":"`+ticket+`"`) {
		t.Fatal(string(raw), e)
	}
	if len(calls) != 2 || calls[0] != (call{"POST", "/v1/nodes/" + node + "/revoke", "{}"}) || calls[1] != (call{"POST", "/v1/node-enrollments/" + ticket + "/cancel", `{"reason":"issuance_reply_lost"}`}) {
		t.Fatalf("unexpected calls %+v", calls)
	}
	if _, e = c.CancelEnrollment(context.Background(), strings.Repeat("e", 32), "withdrawn"); e == nil || !strings.Contains(e.Error(), "conflict") {
		t.Fatal("conflict not surfaced", e)
	}
	for _, bad := range []func() error{
		func() error { _, e := c.RevokeNode(context.Background(), "../x"); return e },
		func() error { _, e := c.RevokeNode(context.Background(), ""); return e },
		func() error { _, e := c.CancelEnrollment(context.Background(), ticket, "because"); return e },
		func() error { _, e := c.CancelEnrollment(context.Background(), "x/../y", "withdrawn"); return e },
	} {
		before := len(calls)
		if bad() == nil || len(calls) != before {
			t.Fatal("invalid administrator request sent")
		}
	}
}

func TestLostEnrollmentReplyNamesTicketForCancellation(t *testing.T) {
	ticket := strings.Repeat("c", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": ticket, "pool": "lab", "expires_at": time.Now().Add(time.Hour), "token": "", "token_available": false})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	_, e := c.IssueEnrollment(context.Background(), "lost", "lab", 600, filepath.Join(privateDir(t), "ticket"))
	if e == nil || !strings.Contains(e.Error(), ticket) || !strings.Contains(e.Error(), "enrollment-ticket-cancel") {
		t.Fatal("lost reply does not name the ticket", e)
	}
}

func TestCancelCertificateRecoveryUsesAdministratorAPI(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	node, ticket := strings.Repeat("a", 32), strings.Repeat("b", 32)
	answer := map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(body)})
		if r.Header.Get("X-CSRF-Token") != "secret-csrf" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("mutation without CSRF/JSON")
		}
		if strings.Split(r.URL.Path, "/")[5] == strings.Repeat("e", 32) {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"recovery_redeemed"}`))
			return
		}
		json.NewEncoder(w).Encode(answer)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	answer = map[string]any{"recovery_id": ticket, "node_id": node, "reason": "withdrawn", "ticket_state": "pending", "replayed": false}
	raw, e := c.CancelCertificateRecovery(context.Background(), node, ticket, "withdrawn")
	if e != nil || !strings.Contains(string(raw), `"ticket_state":"pending"`) {
		t.Fatal(string(raw), e)
	}
	if len(calls) != 1 || calls[0] != (call{"POST", "/v1/nodes/" + node + "/certificate-recoveries/" + ticket + "/cancel", `{"reason":"withdrawn"}`}) {
		t.Fatalf("unexpected calls %+v", calls)
	}
	if _, e = c.CancelCertificateRecovery(context.Background(), node, strings.Repeat("e", 32), "withdrawn"); e == nil || !strings.Contains(e.Error(), "recovery_redeemed") {
		t.Fatal("typed refusal not surfaced", e)
	}
	// A response for another ticket, node, reason or an untyped state is refused.
	for _, bad := range []map[string]any{
		{"recovery_id": strings.Repeat("c", 32), "node_id": node, "reason": "withdrawn", "ticket_state": "pending"},
		{"recovery_id": ticket, "node_id": strings.Repeat("c", 32), "reason": "withdrawn", "ticket_state": "pending"},
		{"recovery_id": ticket, "node_id": node, "reason": "compromised", "ticket_state": "pending"},
		{"recovery_id": ticket, "node_id": node, "reason": "withdrawn", "ticket_state": "consumed"},
	} {
		answer = bad
		if _, e = c.CancelCertificateRecovery(context.Background(), node, ticket, "withdrawn"); e == nil {
			t.Fatal("mismatched cancellation response accepted", bad)
		}
	}
	for _, bad := range []func() error{
		func() error {
			_, e := c.CancelCertificateRecovery(context.Background(), "../x", ticket, "withdrawn")
			return e
		},
		func() error {
			_, e := c.CancelCertificateRecovery(context.Background(), node, "x/../y", "withdrawn")
			return e
		},
		func() error {
			_, e := c.CancelCertificateRecovery(context.Background(), node, ticket, "because")
			return e
		},
	} {
		before := len(calls)
		if bad() == nil || len(calls) != before {
			t.Fatal("invalid administrator request sent")
		}
	}
}

func TestLostCertificateRecoveryReplyNamesTicketForCancellation(t *testing.T) {
	node, ticket := strings.Repeat("1", 32), strings.Repeat("c", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": ticket, "node_id": node, "expires_at": time.Now().Add(time.Minute), "token": "", "token_available": false})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	_, e := c.IssueCertificateRecovery(context.Background(), "lost", node, strings.Repeat("2", 64), strings.Repeat("3", 64), 60, filepath.Join(privateDir(t), "ticket.json"))
	if e == nil || !strings.Contains(e.Error(), ticket) || !strings.Contains(e.Error(), "certificate-recovery-cancel --node "+node) {
		t.Fatal("lost reply does not name the ticket", e)
	}
}

// CKP-104: node-revoke sends the hold-leak acceptance only when asked, names
// the remaining holds of a checkpoint_holds_remain refusal, and passes the
// recorded leak of an accepted revoke through.
func TestRevokeNodeCheckpointHoldGate(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		var in map[string]any
		json.Unmarshal(body, &in)
		switch {
		case in["accept_checkpoint_hold_leak"] == true || in["reason"] == "compromised":
			w.Write([]byte(`{"node_id":"x","revoked":true,"checkpoint_hold_leak":{"basis":"accepted","checkpoint_holds":3,"checkpoint_hold_disk_mib":2048,"holds":[]}}`))
		case in["reason"] == "other":
			w.WriteHeader(204)
		default:
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"checkpoint_holds_remain","node_id":"x","checkpoint_holds":3,"checkpoint_hold_disk_mib":2048,"holds":[]}`))
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	node := strings.Repeat("a", 32)
	_, e := c.RevokeNodeWithReason(context.Background(), node, "decommission")
	var api *APIError
	if !errors.As(e, &api) || api.Status != 409 || api.Code != "checkpoint_holds_remain" || api.CheckpointHolds != 3 || api.CheckpointHoldDiskMiB != 2048 || !strings.Contains(e.Error(), "3 checkpoint holds, 2048 MiB") {
		t.Fatal("refusal", e)
	}
	raw, e := c.RevokeNodeAcceptingHoldLeak(context.Background(), node, "decommission", true)
	if e != nil || !strings.Contains(string(raw), `"checkpoint_hold_leak":{"basis":"accepted","checkpoint_holds":3`) || !strings.Contains(string(raw), `"reason":"decommission"`) {
		t.Fatal("accepted", string(raw), e)
	}
	raw, e = c.RevokeNodeAcceptingHoldLeak(context.Background(), node, "other", false)
	if e != nil || string(raw) != `{"node_id":"`+node+`","reason":"other","revoked":true}` {
		t.Fatal("no holds", string(raw), e)
	}
	want := []string{`{"reason":"decommission"}`, `{"accept_checkpoint_hold_leak":true,"reason":"decommission"}`, `{"reason":"other"}`}
	if fmt.Sprint(bodies) != fmt.Sprint(want) {
		t.Fatalf("bodies %q", bodies)
	}
	if _, e = c.RevokeNodeAcceptingHoldLeak(context.Background(), node, "because", true); e == nil || len(bodies) != 3 {
		t.Fatal("invalid reason sent", e)
	}
}

func TestPublicationHoldersPage(t *testing.T) {
	cursor := strings.Repeat("0123456789abcdef", 6)
	const path = "/v1/publication-credential-holders"
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if cookie, err := r.Cookie("shapebox-dev"); err != nil || cookie.Value != "secret-cookie" || r.Method != "GET" || r.ContentLength != 0 {
			t.Error("expected authenticated holder GET")
		}
		calls = append(calls, r.URL.RequestURI())
		if r.URL.Query().Get("after") == "" {
			fmt.Fprintf(w, `{"holders":[{}],"truncated":true,"next":"%s"}`, cursor)
			return
		}
		io.WriteString(w, `{"holders":[],"truncated":false}`)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	if err := c.Login(t.Context(), "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	first, err := c.PublicationHolders(t.Context(), "", false)
	if err != nil || !strings.Contains(string(first), `"next":"`+cursor+`"`) {
		t.Fatal("first holder page", err, string(first))
	}
	for _, tc := range []struct {
		node         string
		due          bool
		after, query string
	}{
		{"node-a", true, "", "?node=node-a&rotation_due=true"},
		{"", false, cursor, "?after=" + cursor},
		{"node-a", true, cursor, "?after=" + cursor + "&node=node-a&rotation_due=true"},
	} {
		got, err := c.PublicationHoldersPage(t.Context(), tc.node, tc.due, tc.after)
		if err != nil || tc.after != "" && string(got) != `{"holders":[],"truncated":false}` {
			t.Fatal("holder page", err, string(got))
		}
		if calls[len(calls)-1] != path+tc.query {
			t.Fatal("holder requests", calls)
		}
	}
	for _, bad := range []string{cursor[:95], cursor + "a", strings.ToUpper(cursor), cursor[:95] + "g", cursor + "\n"} {
		if _, err := c.PublicationHoldersPage(t.Context(), "", false, bad); err == nil {
			t.Fatal("invalid holder cursor accepted")
		}
	}
	if len(calls) != 4 || calls[0] != path {
		t.Fatal("unexpected holder requests", calls)
	}
}
