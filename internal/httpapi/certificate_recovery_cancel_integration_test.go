//go:build integration

package httpapi

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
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

// TestCertificateRecoveryCancelRouteAnswersUnknownAndForeignAlike covers
// POST /v1/nodes/{node}/certificate-recoveries/{id}/cancel (INS-08): an
// unknown node, an unknown or malformed ticket and another node's ticket
// (live, cancelled or redeemed) answer byte-identical 403 bodies; the owned
// ticket cancels with a typed record, replays, conflicts on a changed reason,
// and then never redeems; a redeemed ticket is a typed 409.
func TestCertificateRecoveryCancelRouteAnswersUnknownAndForeignAlike(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, bootstrap, time.Minute); err != nil {
		t.Fatal(err)
	}
	login, err := svc.RedeemBootstrap(ctx, bootstrap, "recovery-cancel@example.test", "long recovery cancel password", "Lab")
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
	nodes := enrollment.NewStore(db, issuer)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	cfg := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/test", TLSKeyFile: "/test"}
	handler, err := New(svc, cfg, nodes)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	call := func(method, path string, body any) (int, string) {
		t.Helper()
		data, _ := json.Marshal(body)
		r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		if !strings.HasSuffix(path, "/redeem") {
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", login.CSRFToken)
			r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: login.SessionToken})
		}
		resp, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(raw))
	}
	type recovery struct{ node, id, token, csr string }
	expired := func(name string) recovery {
		t.Helper()
		ticket, e := nodes.Issue(ctx, login.User.ID, "lab", "enroll-"+name, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		_, request, e := nodepki.GenerateAgentCSR()
		if e != nil {
			t.Fatal(e)
		}
		identity, e := nodes.Redeem(ctx, ticket.Token, request)
		if e != nil {
			t.Fatal(e)
		}
		for _, q := range []string{
			`UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second' WHERE id=$1`,
			`UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1`,
		} {
			if _, e = db.ExecContext(ctx, q, identity.NodeID); e != nil {
				t.Fatal(e)
			}
		}
		b, _ := pem.Decode(identity.CertificatePEM)
		cert, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		prior := sha256.Sum256(cert.Raw)
		_, next, e := nodepki.GenerateAgentCSR()
		if e != nil {
			t.Fatal(e)
		}
		nb, _ := pem.Decode(next)
		h := sha256.Sum256(nb.Bytes)
		status, out := call("POST", "/v1/nodes/"+identity.NodeID+"/certificate-recovery", map[string]any{"key": "recover-" + name, "prior_fingerprint": hex.EncodeToString(prior[:]), "csr_sha256": hex.EncodeToString(h[:]), "ttl_seconds": 300})
		var issued struct{ ID, Token string }
		if status != 200 || json.Unmarshal([]byte(out), &issued) != nil || issued.Token == "" {
			t.Fatal("issue recovery", status, out)
		}
		return recovery{identity.NodeID, issued.ID, issued.Token, string(next)}
	}
	a, b, c := expired("a"), expired("b"), expired("c")
	path := func(node, id string) string { return "/v1/nodes/" + node + "/certificate-recoveries/" + id + "/cancel" }
	withdrawn := map[string]string{"reason": "withdrawn"}

	// b cancelled and c redeemed through their own paths.
	if status, out := call("POST", path(b.node, b.id), withdrawn); status != 200 {
		t.Fatal("cancel b", status, out)
	}
	if status, out := call("POST", "/v1/node-certificate-recoveries/redeem", map[string]string{"token": c.token, "csr_pem": c.csr}); status != 200 {
		t.Fatal("redeem c", status, out)
	}
	if status, out := call("POST", path(c.node, c.id), withdrawn); status != 409 || out != `{"error":"recovery_redeemed"}` {
		t.Fatal("redeemed ticket", status, out)
	}

	ghost := strings.Repeat("e", 32)
	const refused = `{"error":"unauthorized"}`
	for name, p := range map[string]string{
		"unknown ticket":           path(a.node, ghost),
		"malformed ticket":         path(a.node, "nothex"),
		"unknown node":             path(ghost, a.id),
		"foreign live ticket":      path(a.node, b.id),
		"foreign cancelled ticket": path(a.node, b.id),
		"foreign redeemed ticket":  path(a.node, c.id),
		"live ticket other node":   path(b.node, a.id),
	} {
		for _, reason := range []string{"withdrawn", "compromised"} {
			if status, out := call("POST", p, map[string]string{"reason": reason}); status != 403 || out != refused {
				t.Fatalf("%s (%s): %d %s, want 403 %s", name, reason, status, out, refused)
			}
		}
	}
	for _, bad := range []any{map[string]any{"reason": "because"}, map[string]any{"reason": "withdrawn", "extra": true}, map[string]any{}} {
		if status, out := call("POST", path(a.node, a.id), bad); status != 400 || out != `{"error":"invalid_request"}` {
			t.Fatal("invalid cancellation accepted", bad, status, out)
		}
	}
	if status, _ := call("GET", path(a.node, a.id), nil); status != 405 {
		t.Fatal("cancellation by GET", status)
	}
	if status, _ := call("POST", path(a.node, a.id)+"/x", withdrawn); status != 404 {
		t.Fatal("malformed cancellation path", status)
	}
	// Only the exact certificate-recoveries collection cancels: a sibling
	// segment never reaches the store (the first real cancel below must not
	// be a replay).
	for _, segment := range []string{"certificate-recovery", "certificate-recoveriesx", "enrollments", "x"} {
		if status, out := call("POST", "/v1/nodes/"+a.node+"/"+segment+"/"+a.id+"/cancel", withdrawn); status == 200 {
			t.Fatal("cancellation through another collection", segment, out)
		}
	}

	status, out := call("POST", path(a.node, a.id), map[string]string{"reason": "issuance_reply_lost"})
	var first map[string]any
	if status != 200 || json.Unmarshal([]byte(out), &first) != nil || first["recovery_id"] != a.id || first["node_id"] != a.node || first["reason"] != "issuance_reply_lost" || first["ticket_state"] != "pending" || first["replayed"] != false || first["cancelled_by"] != login.User.ID || strings.Contains(out, a.token) || strings.Contains(out, "token") {
		t.Fatal("cancel", status, out)
	}
	status, out = call("POST", path(a.node, a.id), map[string]string{"reason": "issuance_reply_lost"})
	var replay map[string]any
	if status != 200 || json.Unmarshal([]byte(out), &replay) != nil || replay["replayed"] != true || replay["cancelled_at"] != first["cancelled_at"] {
		t.Fatal("replay", status, out)
	}
	if status, out := call("POST", path(a.node, a.id), map[string]string{"reason": "compromised"}); status != 409 || out != `{"error":"conflict"}` {
		t.Fatal("reason change", status, out)
	}
	if status, out := call("POST", "/v1/node-certificate-recoveries/redeem", map[string]string{"token": a.token, "csr_pem": a.csr}); status != 403 || out != refused {
		t.Fatal("cancelled ticket redeemed", status, out)
	}
}
