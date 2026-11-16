//go:build integration

package httpapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/nodepki"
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
	status, rotated := request(nodeClient, "/v1/nodes/rotate", rotation, false)
	if status != 200 || rotated["node_id"] != identity["node_id"] {
		t.Fatalf("rotation: %d %v", status, rotated)
	}
	status, replayed := request(nodeClient, "/v1/nodes/rotate", rotation, false)
	if status != 200 || replayed["certificate_pem"] != rotated["certificate_pem"] {
		t.Fatal("rotation replay changed identity")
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
	status, _ = request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 {
		t.Fatal("retired identity accepted")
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
	status, _ = request(newClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 {
		t.Fatal("revoked identity accepted on existing connection")
	}
}
