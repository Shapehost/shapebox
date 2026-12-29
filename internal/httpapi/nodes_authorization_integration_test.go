//go:build integration

package httpapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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

func TestNodeAdminAuthorizationAndUntrustedInventory(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.RedeemBootstrap(ctx, token, "inventory-admin@example.test", "long inventory test password", "Lab")
	if err != nil {
		t.Fatal(err)
	}
	// Separate fixture identity, copied PHC only; no public user-provisioning API is assumed.
	if _, err = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) SELECT 'inventory-viewer','inventory-viewer@example.test',password_hash,false FROM auth_users WHERE id=$1`, admin.User.ID); err != nil {
		t.Fatal(err)
	}
	viewer, err := svc.Login(ctx, "inventory-viewer@example.test", "long inventory test password")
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
	handler, err := New(svc, config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}, enrollment.NewStore(db, issuer))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.Config.Handler = handler
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	request := func(client *http.Client, method, path string, body any, session, csrf string) (int, map[string]any) {
		t.Helper()
		var data []byte
		if body != nil {
			var e error
			data, e = json.Marshal(body)
			if e != nil {
				t.Fatal(e)
			}
		}
		r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
		}
		if session != "" {
			r.Header.Set("Origin", origin)
			r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: session})
			if csrf != "" {
				r.Header.Set("X-CSRF-Token", csrf)
			}
		}
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		out := map[string]any{}
		if response.StatusCode != 204 {
			if e = json.NewDecoder(response.Body).Decode(&out); e != nil {
				t.Fatal(e)
			}
		}
		return response.StatusCode, out
	}
	client := server.Client()
	issue := map[string]any{"pool": "lab", "key": "denied-ticket", "ttl_seconds": 600}
	artifactInput := map[string]any{"pool": "lab", "key": strings.Repeat("a", 32), "artifacts": map[string]string{"architecture": "amd64", "helper": strings.Repeat("a", 64), "firecracker": strings.Repeat("b", 64), "jailer": strings.Repeat("c", 64), "kernel": strings.Repeat("d", 64), "rootfs": strings.Repeat("e", 64), "data_disk": strings.Repeat("f", 64)}}
	for _, test := range []struct {
		method, path string
		body         any
	}{{"GET", "/v1/node-artifact-policies", nil}, {"POST", "/v1/node-artifact-policies", artifactInput}, {"POST", "/v1/node-artifact-policies/" + strings.Repeat("a", 32) + "/revoke", map[string]any{}}, {"GET", "/v1/nodes", nil}, {"POST", "/v1/node-enrollments", issue}, {"POST", "/v1/nodes/unknown/revoke", map[string]any{}}} {
		status, _ := request(client, test.method, test.path, test.body, viewer.SessionToken, viewer.CSRFToken)
		if status != 403 {
			t.Fatalf("nonadmin %s %s: %d", test.method, test.path, status)
		}
	}
	for _, test := range []struct {
		path string
		body any
	}{{"/v1/node-artifact-policies", map[string]any{}}, {"/v1/node-artifact-policies/" + strings.Repeat("a", 32) + "/revoke", map[string]any{}}, {"/v1/node-enrollments", issue}, {"/v1/nodes/unknown/revoke", map[string]any{}}} {
		status, _ := request(client, "POST", test.path, test.body, admin.SessionToken, "")
		if status != 403 {
			t.Fatalf("missing CSRF %s: %d", test.path, status)
		}
	}
	hostile := `<img src=x onerror="alert(1)">`
	issue = map[string]any{"pool": hostile, "key": "hostile-pool", "ttl_seconds": 600}
	status, ticket := request(client, "POST", "/v1/node-enrollments", issue, admin.SessionToken, admin.CSRFToken)
	if status != 200 || ticket["pool"] != hostile {
		t.Fatalf("bounded pool roundtrip: %d", status)
	}
	nodeKey, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	status, identity := request(client, "POST", "/v1/node-enrollments/redeem", map[string]string{"token": ticket["token"].(string), "csr_pem": string(csr)}, "", "")
	if status != 200 {
		t.Fatalf("redeem: %d", status)
	}
	pair, err := tls.X509KeyPair([]byte(identity["certificate_pem"].(string)), nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
	defer transport.CloseIdleConnections()
	machine := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	status, node := request(machine, "POST", "/v1/nodes/heartbeat", map[string]any{"sequence": 1, "capabilities": map[string]any{"state": "Ready", "platform_admin": true, "label": hostile, "publication_storage_full_total": 7}}, "", "")
	if status != 200 || node["state"] != "Validating" || node["capabilities"].(map[string]any)["label"] != hostile {
		t.Fatalf("untrusted capabilities changed state or lost value: %d", status)
	}
	status, _ = request(machine, "POST", "/v1/nodes/heartbeat", map[string]any{"sequence": 2, "capabilities": map[string]any{"label": strings.Repeat("x", 17000)}}, "", "")
	if status != 400 && status != 413 {
		t.Fatalf("oversized capabilities accepted: %d", status)
	}
	status, _ = request(machine, "POST", "/v1/nodes/heartbeat", map[string]any{"sequence": 2, "capabilities": map[string]any{"publication_storage_full_total": "7"}}, "", "")
	if status != 400 {
		t.Fatalf("invalid capacity counter accepted: %d", status)
	}
	status, inventory := request(client, "GET", "/v1/nodes", nil, admin.SessionToken, admin.CSRFToken)
	if status != 200 {
		t.Fatalf("admin inventory: %d", status)
	}
	nodes := inventory["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(map[string]any)["state"] != "Validating" || nodes[0].(map[string]any)["sequence"] != float64(1) {
		t.Fatal("rejected heartbeat mutated inventory")
	}
	if nodes[0].(map[string]any)["capabilities"].(map[string]any)["publication_storage_full_total"] != float64(7) {
		t.Fatal("admin inventory lost the last valid storage refusal count")
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id=$1", admin.User.ID); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path string
		body         any
	}{{"GET", "/v1/node-artifact-policies", nil}, {"POST", "/v1/node-artifact-policies", artifactInput}, {"POST", "/v1/node-artifact-policies/" + strings.Repeat("a", 32) + "/revoke", map[string]any{}}, {"GET", "/v1/nodes", nil}, {"POST", "/v1/node-enrollments", issue}, {"POST", "/v1/nodes/" + identity["node_id"].(string) + "/revoke", map[string]any{}}} {
		status, _ = request(client, test.method, test.path, test.body, admin.SessionToken, admin.CSRFToken)
		if status != 403 {
			t.Fatalf("demoted live session %s: %d", test.path, status)
		}
	}
	var state string
	if err = db.QueryRowContext(ctx, "SELECT state FROM nodes WHERE id=$1", identity["node_id"]).Scan(&state); err != nil || state != "Validating" {
		t.Fatal("unauthorized revoke mutated node", err)
	}
}
