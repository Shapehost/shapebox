//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/migrations"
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
	// stdlib.OpenDB copies ConnConfig shallowly, so admin shares RuntimeParams with
	// cfg; the tagged pool gets its own copy so no admin connection carries the tag.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	// Tags this pool's backends so cleanup can find connections that outlive db.Close.
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := dropHTTPTestSchema(clean, admin, schema); err != nil {
			t.Error(err)
		}
		admin.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, admin, schema)
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}

// dropHTTPTestSchema removes a schema whose pool was tagged with
// application_name=schema. sql.DB.Close does not wait for checked-out
// connections, and hijacked handlers outlive the test body: the terminal attach
// handler releases its attachment on a context.Background timeout after the
// browser socket closes. Such a transaction could hold row locks while DROP
// SCHEMA CASCADE acquired its own, occasionally failing cleanup with a deadlock
// (seen in TestTerminalGatewayNaturalEndDrainsOutputBeforeClosingMetadata).
// Terminating the pool's remaining backends first leaves DROP nothing to
// contend with; a bounded deadlock retry covers any other session.
func dropHTTPTestSchema(ctx context.Context, admin *sql.DB, schema string) error {
	for {
		var remaining int
		if err := admin.QueryRowContext(ctx, `SELECT count(pg_terminate_backend(pid, 1000)) FROM pg_stat_activity WHERE application_name=$1 AND pid<>pg_backend_pid()`, schema).Scan(&remaining); err != nil {
			return fmt.Errorf("terminate schema pool: %w", err)
		}
		if remaining == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("schema pool backends remain: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	for attempt := 1; ; attempt++ {
		_, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
		var pgErr *pgconn.PgError
		if err == nil || attempt == 3 || !errors.As(err, &pgErr) || pgErr.Code != "40P01" {
			return err
		}
	}
}

func TestHTTPTestSchemaDropTerminatesStragglingPoolTransactions(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	var id [12]byte
	if _, err = rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	schema := "http_test_" + hex.EncodeToString(id[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema+"; CREATE TABLE "+schema+".held(id int PRIMARY KEY); INSERT INTO "+schema+".held VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	dropped := false
	defer func() {
		if !dropped {
			admin.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		}
	}()
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A straggler holds a row lock in an open transaction, as a late handler would.
	if _, err = conn.ExecContext(ctx, "BEGIN; UPDATE held SET id=1"); err != nil {
		t.Fatal(err)
	}
	db.Close() // returns without waiting for the checked-out connection
	drop, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err = dropHTTPTestSchema(drop, admin, schema); err != nil {
		t.Fatal("cleanup blocked by straggling pool transaction:", err)
	}
	dropped = true
	var exists bool
	if err = admin.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)", schema).Scan(&exists); err != nil || exists {
		t.Fatal("schema survived cleanup", err)
	}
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

// requireAdminUntagged fails when a connection the admin pool dials now
// carries the fixture pool's search_path or application_name. stdlib.OpenDB
// keeps the ConnConfig's RuntimeParams map and dials lazily, so a fixture
// configuration that is not its own Copy leaks into later admin connections.
// The admin pool has dialed at most one connection so far, so the second
// checkout is dialed here, after the fixture's parameters were set.
func requireAdminUntagged(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	held, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fresh, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	var application, searchPath string
	if err = fresh.QueryRowContext(ctx, `SELECT current_setting('application_name'), current_setting('search_path')`).Scan(&application, &searchPath); err != nil {
		t.Fatal(err)
	}
	if application == schema || searchPath == schema {
		t.Fatalf("admin pool carries the fixture pool's parameters: application_name=%q search_path=%q", application, searchPath)
	}
}
