//go:build integration

package httpapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentHTTPRequiresMTLSAndRevocation(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, bootstrap, time.Minute); err != nil {
		t.Fatal(err)
	}
	login, err := svc.RedeemBootstrap(ctx, bootstrap, "node-admin@example.test", "long enrollment password", "Lab")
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
	handler.(*Handler).machines = machines.NewStore(db)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	request := func(client *http.Client, path string, body any, admin bool) (int, map[string]any) {
		t.Helper()
		data, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		r, e := http.NewRequestWithContext(ctx, "POST", origin+path, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		if admin {
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", login.CSRFToken)
			r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: login.SessionToken})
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

	for _, path := range []string{"/v1/nodes/qualification/status", "/v1/nodes/qualification/retire"} {
		status, _ := request(server.Client(), path, map[string]string{"key": "0123456789abcdef0123456789abcdef"}, false)
		if status != 401 {
			t.Fatal("recovery without certificate", path, status)
		}
		status, _ = request(server.Client(), path, map[string]string{"key": "0123456789abcdef0123456789abcdef"}, true)
		if status != 403 {
			t.Fatal("browser session on recovery endpoint", path, status)
		}
	}
	for _, browser := range []bool{false, true} {
		status, _ := request(server.Client(), "/v1/node-certificate-recoveries/redeem", map[string]string{"token": "invalid", "csr_pem": "invalid"}, browser)
		want := 403
		if status != want {
			t.Fatal("recovery redemption authority", browser, status)
		}
	}
	statusNoSession, _ := request(server.Client(), "/v1/nodes/0123456789abcdef0123456789abcdef/certificate-recovery", map[string]any{"key": "recovery", "prior_fingerprint": strings.Repeat("a", 64), "csr_sha256": strings.Repeat("b", 64), "ttl_seconds": 60}, false)
	if statusNoSession != 403 {
		t.Fatal("recovery issuance requires browser Origin and admin session", statusNoSession)
	}
	client := server.Client()
	status, ticket := request(client, "/v1/node-enrollments", map[string]any{"pool": "default", "key": "ticket1", "ttl_seconds": 600}, true)
	if status != 200 || ticket["token"] == "" || ticket["reserved_node_id"] == nil || len(ticket["reserved_node_id"].(string)) != 32 {
		t.Fatalf("issue %d %v", status, ticket)
	}
	status, replay := request(client, "/v1/node-enrollments", map[string]any{"pool": "default", "key": "ticket1", "ttl_seconds": 600}, true)
	if status != 200 || replay["token"] != "" || replay["id"] != ticket["id"] || replay["reserved_node_id"] != ticket["reserved_node_id"] {
		t.Fatal("ticket replay disclosed/reissued credential")
	}
	nodeKey, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	status, identity := request(client, "/v1/node-enrollments/redeem", map[string]string{"token": ticket["token"].(string), "csr_pem": string(csr)}, false)
	if status != 200 || identity["node_id"] != ticket["reserved_node_id"] {
		t.Fatalf("redeem %d %v", status, identity)
	}
	heartbeat := map[string]any{"sequence": 1, "capabilities": map[string]any{"state": "Ready", "os": "linux"}}
	status, _ = request(client, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 401 {
		t.Fatal("heartbeat without mTLS accepted")
	}
	pair, err := tls.X509KeyPair([]byte(identity["certificate_pem"].(string)), nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
	defer transport.CloseIdleConnections()
	nodeClient := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	for _, endpoint := range []string{"/v1/nodes/qualification/challenge", "/v1/nodes/qualification/result", transitionAcceptPath, qualificationProvenanceAuthorizePath} {
		if status, _ := request(client, endpoint, map[string]any{}, false); status != 401 {
			t.Fatal("qualification without mTLS", endpoint, status)
		}
		if status, _ := request(nodeClient, endpoint, map[string]any{}, true); status != 403 {
			t.Fatal("browser credentials used for qualification", endpoint, status)
		}
		if status, _ := request(nodeClient, endpoint, map[string]any{"unknown": "field"}, false); status != 400 {
			t.Fatal("unrecognized qualification input", endpoint, status)
		}
	}
	// None of these may consume the first sequence. RawMessage preserves
	// duplicate names that a Go map cannot represent.
	for name, body := range map[string]string{
		"sequence":     `{"sequence":2,"sequence":1,"capabilities":{}}`,
		"case":         `{"Sequence":1,"capabilities":{}}`,
		"capabilities": `{"sequence":1,"capabilities":{"host_stack":null},"capabilities":{}}`,
		"stack":        `{"sequence":1,"capabilities":{"host_stack":null,"host_\u0073tack":{"version":1,"state":"unbaselined"}}}`,
		"state":        `{"sequence":1,"capabilities":{"host_stack":{"version":1,"state":"unverified","state":"unbaselined"}}}`,
		"stack_alias":  `{"sequence":1,"capabilities":{"hostStack":{"version":1,"state":"unverified"}}}`,
		"wrong_case":   `{"sequence":1,"capabilities":{"host_stack":{"version":1,"State":"unbaselined"}}}`,
	} {
		if status, _ := request(nodeClient, "/v1/nodes/heartbeat", json.RawMessage(body), false); status != 400 {
			t.Fatal("ambiguous heartbeat", name, status)
		}
	}
	status, node := request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 200 || node["state"] != "Validating" {
		t.Fatalf("heartbeat/Ready escalation %d %v", status, node)
	}
	status, _ = request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 409 {
		t.Fatal("replayed heartbeat accepted")
	}
	newKey, newCSR, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	rotation := map[string]string{"rotation_key": "0123456789abcdef0123456789abcdef", "csr_pem": string(newCSR)}
	status, _ = request(client, "/v1/nodes/rotate", rotation, false)
	if status != 401 {
		t.Fatal("rotation without mTLS accepted")
	}
	// SEC-07 S3: with the audit chain head held past the lock timeout, the
	// rotation answers the retryable 503 and commits nothing, so the node's
	// retry with the same rotation key and CSR rotates exactly once.
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	status, busy := request(nodeClient, "/v1/nodes/rotate", rotation, false)
	audit.Configure(audit.Recorder{})
	_ = holder.Rollback()
	var receipts int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM node_rotation_receipts`).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if status != 503 || len(busy) != 1 || busy["error"] != "temporarily_unavailable" || receipts != 0 {
		t.Fatal("rotation without its audit event", status, busy, receipts)
	}
	status, rotated := request(nodeClient, "/v1/nodes/rotate", rotation, false)
	if status != 200 || rotated["node_id"] != identity["node_id"] {
		t.Fatalf("rotation: %d %v", status, rotated)
	}
	status, replayed := request(nodeClient, "/v1/nodes/rotate", rotation, false)
	if status != 200 || replayed["certificate_pem"] != rotated["certificate_pem"] {
		t.Fatal("rotation replay changed identity")
	}
	var rotations int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='certificate.rotate' AND target_id=$1`, identity["node_id"]).Scan(&rotations); err != nil || rotations != 1 {
		t.Fatal("rotation events", rotations, err)
	}
	newPair, err := tls.X509KeyPair([]byte(rotated["certificate_pem"].(string)), newKey)
	if err != nil {
		t.Fatal(err)
	}
	newTransport := transport.Clone()
	newTransport.TLSClientConfig = transport.TLSClientConfig.Clone()
	newTransport.TLSClientConfig.Certificates = []tls.Certificate{newPair}
	defer newTransport.CloseIdleConnections()
	newClient := &http.Client{Transport: newTransport, Timeout: 10 * time.Second}
	ack := map[string]string{"rotation_key": rotation["rotation_key"]}
	status, _ = request(nodeClient, "/v1/nodes/rotate/ack", ack, false)
	if status != 403 {
		t.Fatalf("old identity acknowledged rotation: %d", status)
	}
	status, _ = request(newClient, "/v1/nodes/rotate/ack", ack, false)
	if status != 200 {
		t.Fatalf("ack failed: %d", status)
	}
	heartbeat["sequence"] = 2
	status, refused := request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 || refused["error"] != "unauthorized" || refused["node_id"] != nil {
		t.Fatal("retired identity accepted or refused as revoked", status, refused)
	}
	status, node = request(newClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 200 || node["state"] != "Validating" {
		t.Fatal("rotated heartbeat rejected or Ready")
	}
	status, _ = request(client, "/v1/nodes/"+identity["node_id"].(string)+"/revoke", map[string]any{}, true)
	if status != 204 {
		t.Fatal("revoke failed")
	}
	heartbeat["sequence"] = 3
	revokedAnswer := map[string]any{"error": "node_revoked", "node_id": identity["node_id"]}
	status, refused = request(newClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 || len(refused) != 2 || refused["error"] != revokedAnswer["error"] || refused["node_id"] != revokedAnswer["node_id"] {
		t.Fatal("revoked identity not refused with the typed revocation on existing connection", status, refused)
	}
	// Rotation and qualification answer the same typed revocation; the node
	// agent stops on it (nodeclient.ErrNodeRevoked).
	nextKey := map[string]string{"rotation_key": "fedcba9876543210fedcba9876543210", "csr_pem": string(newCSR)}
	for path, body := range map[string]any{"/v1/nodes/rotate": nextKey, "/v1/nodes/qualification/status": map[string]string{"key": "0123456789abcdef0123456789abcdef"}} {
		status, refused = request(newClient, path, body, false)
		if status != 403 || refused["error"] != "node_revoked" || refused["node_id"] != identity["node_id"] {
			t.Fatal("revoked identity not typed", path, status, refused)
		}
	}
	// The retired certificate of the same node also names the revocation:
	// the control plane matched it to this node before answering.
	status, refused = request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 || refused["error"] != "node_revoked" || refused["node_id"] != identity["node_id"] {
		t.Fatal("retired certificate of a revoked node", status, refused)
	}
	// Without a verified client certificate nothing is disclosed.
	status, refused = request(client, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 401 || refused["error"] != "node_identity_required" {
		t.Fatal("unauthenticated request learned the revocation", status, refused)
	}
	// A certificate from the node issuer that no node holds is refused
	// without naming any node.
	strayKey, strayCSR, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	strayRequest, err := nodepki.ParseCSR(strayCSR)
	if err != nil {
		t.Fatal(err)
	}
	strayPEM, _, err := issuer.Issue(strayRequest, identity["node_id"].(string), "default")
	if err != nil {
		t.Fatal(err)
	}
	strayPair, err := tls.X509KeyPair(strayPEM, strayKey)
	if err != nil {
		t.Fatal(err)
	}
	strayTransport := transport.Clone()
	strayTransport.TLSClientConfig = transport.TLSClientConfig.Clone()
	strayTransport.TLSClientConfig.Certificates = []tls.Certificate{strayPair}
	defer strayTransport.CloseIdleConnections()
	status, refused = request(&http.Client{Transport: strayTransport, Timeout: 10 * time.Second}, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 || refused["error"] != "unauthorized" || refused["node_id"] != nil {
		t.Fatal("unregistered certificate named the revoked node", status, refused)
	}
}
