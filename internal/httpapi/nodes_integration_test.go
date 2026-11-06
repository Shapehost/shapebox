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
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"net/http"
	"net/http/httptest"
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
	client := server.Client()
	status, ticket := request(client, "/v1/node-enrollments", map[string]any{"pool": "default", "key": "ticket1", "ttl_seconds": 600}, true)
	if status != 200 || ticket["token"] == "" {
		t.Fatalf("issue %d %v", status, ticket)
	}
	status, replay := request(client, "/v1/node-enrollments", map[string]any{"pool": "default", "key": "ticket1", "ttl_seconds": 600}, true)
	if status != 200 || replay["token"] != "" || replay["id"] != ticket["id"] {
		t.Fatal("ticket replay disclosed/reissued credential")
	}
	nodeKey, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	status, identity := request(client, "/v1/node-enrollments/redeem", map[string]string{"token": ticket["token"].(string), "csr_pem": string(csr)}, false)
	if status != 200 {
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
	status, node := request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 200 || node["state"] != "Validating" {
		t.Fatalf("heartbeat/Ready escalation %d %v", status, node)
	}
	status, _ = request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 409 {
		t.Fatal("replayed heartbeat accepted")
	}
	status, _ = request(client, "/v1/nodes/"+identity["node_id"].(string)+"/revoke", map[string]any{}, true)
	if status != 204 {
		t.Fatal("revoke failed")
	}
	heartbeat["sequence"] = 2
	status, _ = request(nodeClient, "/v1/nodes/heartbeat", heartbeat, false)
	if status != 403 {
		t.Fatal("revoked identity accepted on existing connection")
	}
}
