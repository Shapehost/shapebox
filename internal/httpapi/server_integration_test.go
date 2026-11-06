//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/operations"
	"github.com/ccycv/agents-cloud/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func httpDatabase(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	var id [12]byte
	if _, err = rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	schema := "http_test_" + hex.EncodeToString(id[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close()
		cancel()
	})
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}
func TestBrowserBootstrapSessionAndScope(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, token, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	cfg := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/test-cert", TLSKeyFile: "/test-key"}
	handler, err := New(svc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	request := func(method, path string, body any, cookie *http.Cookie, csrf, source string) (*http.Response, map[string]any) {
		t.Helper()
		var payload io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			payload = bytes.NewReader(b)
		}
		r, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
		if err != nil {
			t.Fatal(err)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", source)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var value map[string]any
		if response.StatusCode != 204 {
			if err = json.NewDecoder(response.Body).Decode(&value); err != nil {
				t.Fatal(err)
			}
		}
		return response, value
	}
	response, session := request("POST", "/v1/bootstrap", map[string]string{"token": token, "email": "admin@example.test", "password": "a long test password", "project": "Lab"}, nil, "", origin)
	if response.StatusCode != 200 {
		t.Fatalf("bootstrap status=%d response=%v", response.StatusCode, session)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing session cookie")
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-agents-cloud" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("insecure cookie: %+v", cookie)
	}
	if _, leak := session["session_token"]; leak {
		t.Fatal("raw session JSON")
	}
	csrf := session["csrf"].(string)
	response, reloaded := request("GET", "/v1/session", nil, cookie, "", "")
	if response.StatusCode != 200 || reloaded["csrf"] != csrf {
		t.Fatal("CSRF session reload")
	}
	response, projects := request("GET", "/v1/projects", nil, cookie, "", "")
	if response.StatusCode != 200 {
		t.Fatal(projects)
	}
	projectID := projects["projects"].([]any)[0].(map[string]any)["id"].(string)
	op, _, err := (operations.Store{DB: db}).Admit(ctx, operations.Request{ProjectID: projectID, Action: "test", IdempotencyKey: "http", DesiredState: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	response, _ = request("GET", "/v1/projects/"+projectID+"/operations/"+op.ID, nil, cookie, "", "")
	if response.StatusCode != 200 {
		t.Fatal("authorized operation unavailable")
	}
	response, _ = request("GET", "/v1/projects/foreign/operations/"+op.ID, nil, cookie, "", "")
	if response.StatusCode != 404 {
		t.Fatal("cross-project disclosure")
	}
	for _, check := range []struct{ csrf, origin string }{{"", origin}, {"wrong", origin}, {csrf, "https://attacker.invalid"}} {
		response, _ = request("POST", "/v1/logout", map[string]any{}, cookie, check.csrf, check.origin)
		if response.StatusCode != 403 {
			t.Fatal("mutation boundary bypass")
		}
	}
	response, _ = request("POST", "/v1/logout", map[string]any{}, cookie, csrf, origin)
	if response.StatusCode != 204 {
		t.Fatal("logout failed")
	}
	response, _ = request("GET", "/v1/session", nil, cookie, "", "")
	if response.StatusCode != 401 {
		t.Fatal("revoked cookie accepted")
	}
	response, _ = request("POST", "/v1/bootstrap", map[string]string{"token": token, "email": "other@example.test", "password": "a long test password", "project": "Other"}, nil, "", origin)
	if response.StatusCode != 409 {
		t.Fatal("bootstrap replay accepted")
	}
	// Reconstruct handler/service over persisted database: login still works.
	fresh, err := New(auth.NewService(db), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Test reconstruction directly; do not mutate a live server handler concurrently.
	body := bytes.NewBufferString(`{"email":"admin@example.test","password":"a long test password"}`)
	r := httptest.NewRequest("POST", origin+"/v1/login", body)
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	fresh.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("login after reconstruction: %d %s", w.Code, w.Body.String())
	}
}
