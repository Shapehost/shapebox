//go:build integration

package httpapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func accountRecoveryBrowserDSN(original, schema string) (string, error) {
	if !regexp.MustCompile(`^account_browser_[0-9a-f]{24}$`).MatchString(schema) {
		return "", fmt.Errorf("invalid fixture schema")
	}
	if strings.HasPrefix(original, "postgres://") || strings.HasPrefix(original, "postgresql://") {
		u, e := url.Parse(original)
		if e != nil {
			return "", fmt.Errorf("invalid fixture DSN")
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	// Keyword DSNs use the final occurrence, preserving every original option.
	return original + " search_path='" + schema + "'", nil
}

func TestAccountRecoveryBrowserDSNPreservesOptions(t *testing.T) {
	schema := "account_browser_0123456789abcdef01234567"
	for _, source := range []string{"postgres://127.0.0.1/agents_cloud_test?sslmode=disable&application_name=fixture&search_path=public", "host=127.0.0.1 dbname=agents_cloud_test sslmode=disable application_name=fixture search_path=public"} {
		emitted, e := accountRecoveryBrowserDSN(source, schema)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := pgx.ParseConfig(emitted)
		if e != nil || parsed.RuntimeParams["search_path"] != schema || parsed.RuntimeParams["application_name"] != "fixture" || !accountRecoveryBrowserDatabaseAllowed(parsed) {
			t.Fatal("DSN serialization lost isolation or options")
		}
	}
	if _, e := accountRecoveryBrowserDSN("host=localhost", "public"); e == nil {
		t.Fatal("foreign schema accepted")
	}
}

func accountRecoveryBrowserDatabaseAllowed(c *pgx.ConnConfig) bool {
	if c == nil || c.Database != "agents_cloud_test" {
		return false
	}
	switch c.Host {
	case "localhost", "127.0.0.1", "::1":
	default:
		return false
	}
	for _, fallback := range c.Fallbacks {
		if fallback.Host != "localhost" && fallback.Host != "127.0.0.1" && fallback.Host != "::1" {
			return false
		}
	}
	return true
}

func TestAccountRecoveryBrowserDatabaseGuard(t *testing.T) {
	for _, tc := range []struct {
		dsn     string
		allowed bool
	}{
		{"postgres://127.0.0.1/agents_cloud_test", true},
		{"postgres://localhost/agents_cloud_test", true},
		{"postgres://[::1]/agents_cloud_test", true},
		{"postgres://remote.example/agents_cloud_test", false},
		{"postgres://127.0.0.1/production", false},
		{"postgres://127.0.0.1,remote.example/agents_cloud_test", false},
	} {
		c, err := pgx.ParseConfig(tc.dsn)
		if err != nil {
			t.Fatal("invalid test configuration")
		}
		if accountRecoveryBrowserDatabaseAllowed(c) != tc.allowed {
			t.Fatal("database guard mismatch", tc.dsn)
		}
	}
	if accountRecoveryBrowserDatabaseAllowed(nil) {
		t.Fatal("nil configuration allowed")
	}
}

func TestAccountRecoveryBrowserFixture(t *testing.T) {
	dir := os.Getenv("AGENTS_CLOUD_ACCOUNT_RECOVERY_BROWSER_DIR")
	if dir == "" {
		t.Skip("opt-in private browser directory required")
	}
	if !filepath.IsAbs(dir) || recoveryBrowserPrivate(dir, true) != nil {
		t.Fatal("unsafe browser directory")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("browser directory must be empty")
	}
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("isolated PostgreSQL required")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid database configuration")
	}
	if !accountRecoveryBrowserDatabaseAllowed(cfg) {
		t.Fatal("browser fixture requires the isolated loopback test database")
	}
	nonce, _ := auth.GenerateToken()
	suffix := fmt.Sprintf("%x", []byte(nonce)[:12])
	schema := "account_browser_" + suffix
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	if _, e = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal("schema creation failed")
	}
	// The fixture pool gets its own copy: stdlib.OpenDB copies ConnConfig
	// shallowly, so the admin pool would otherwise share RuntimeParams.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	result := map[string]any{"completed": false, "credential_cleanup_completed": false}
	var server *httptest.Server
	defer func() {
		if server != nil {
			server.Close()
		}
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_, dropErr := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE")
		removed := true
		for _, name := range []string{"handoff.json", "server.json", "database.url", "recovered-password", "ca.pem", "complete.json"} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				removed = false
			}
		}
		result["credential_cleanup_completed"] = removed
		result["schema_cleanup_completed"] = dropErr == nil
		if !removed || dropErr != nil {
			result["completed"] = false
			t.Error("fixture cleanup failed")
		}
		if recoveryBrowserWrite(filepath.Join(dir, "fixture-result.json"), result) != nil {
			t.Error("result write failed")
		}
	}()
	requireAdminUntagged(t, ctx, admin, schema)
	if migrations.Apply(ctx, db) != nil {
		t.Fatal("migration failed")
	}
	s := auth.NewService(db)
	bootstrap, _ := auth.GenerateToken()
	old, _ := auth.GenerateToken()
	next, _ := auth.GenerateToken()
	recovered, _ := auth.GenerateToken()
	if s.IssueBootstrap(ctx, bootstrap, time.Minute) != nil {
		t.Fatal("bootstrap failed")
	}
	login, e := s.RedeemBootstrap(ctx, bootstrap, "account-admin@example.test", old, "Account recovery")
	if e != nil {
		t.Fatal("bootstrap redemption failed")
	}
	otherID := "other-" + suffix
	otherEmail := "account-other@example.test"
	if _, e = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) SELECT $1,$2,password_hash FROM auth_users WHERE id=$3`, otherID, otherEmail, login.User.ID); e != nil {
		t.Fatal("other user seed failed")
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Other account')`, otherID); e != nil {
		t.Fatal("other project seed failed")
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$1,'owner')`, otherID); e != nil {
		t.Fatal("other membership seed failed")
	}
	other, e := s.Login(ctx, otherEmail, old)
	if e != nil {
		t.Fatal("other login failed")
	}
	var membershipsBefore string
	if db.QueryRowContext(ctx, `SELECT COALESCE(json_agg(m ORDER BY project_id,user_id)::text,'[]') FROM project_memberships m`).Scan(&membershipsBefore) != nil {
		t.Fatal("membership snapshot failed")
	}
	server = httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	c := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: filepath.Join(dir, "database.url"), TLSCertFile: filepath.Join(dir, "ca.pem"), TLSKeyFile: filepath.Join(dir, "unused-key")}
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal("ephemeral enrollment CA failed")
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal("ephemeral enrollment issuer failed")
	}
	h, e := NewWithMachines(s, c, enrollment.NewStore(db, issuer), machines.NewStore(db))
	if e != nil {
		t.Fatal("HTTP configuration failed")
	}
	server.Config.Handler = h
	server.StartTLS()
	// Check the same authenticated dashboard request before releasing the browser handoff.
	req, _ := http.NewRequestWithContext(ctx, "GET", origin+"/v1/nodes", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: login.SessionToken})
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal("dashboard node inventory preflight failed")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("dashboard node inventory unavailable")
	}

	write := func(name string, b []byte) {
		t.Helper()
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal("private file creation failed")
		}
		_, e = f.Write(b)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil || ce != nil {
			t.Fatal("private file write failed")
		}
	}
	emittedDSN, err := accountRecoveryBrowserDSN(dsn, schema)
	if err != nil {
		t.Fatal("fixture DSN serialization failed")
	}
	write("database.url", []byte(emittedDSN))
	// Reopen the exact emitted CLI configuration, not the mutated in-memory cfg.
	emittedConfig, err := pgx.ParseConfig(emittedDSN)
	if err != nil || !accountRecoveryBrowserDatabaseAllowed(emittedConfig) {
		t.Fatal("emitted database configuration rejected")
	}
	cliDB := stdlib.OpenDB(*emittedConfig)
	var actualSchema string
	verifyErr := migrations.Verify(ctx, cliDB)
	schemaErr := cliDB.QueryRowContext(ctx, "SELECT current_schema()").Scan(&actualSchema)
	cliDB.Close()
	if verifyErr != nil || schemaErr != nil || actualSchema != schema {
		t.Fatal("CLI database schema preflight failed")
	}

	write("recovered-password", []byte(recovered))
	write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	raw, _ := json.Marshal(c)
	write("server.json", raw)
	checks := []string{"password_changed", "all_sessions_signed_out", "old_password_denied", "new_password_login", "local_recovery_completed", "intermediate_password_denied", "recovered_password_login", "other_user_preserved", "mobile", "console_clean"}
	if recoveryBrowserWrite(filepath.Join(dir, "handoff.json"), map[string]any{"origin": origin, "nonce": nonce, "email": login.User.Email, "old_password": old, "new_password": next, "recovered_password": recovered, "other_email": otherEmail, "other_password": old, "config_file": filepath.Join(dir, "server.json"), "password_file": filepath.Join(dir, "recovered-password"), "ca_file": filepath.Join(dir, "ca.pem"), "completion_file": filepath.Join(dir, "complete.json"), "required_checks": checks}) != nil {
		t.Fatal("handoff failed")
	}
	var receipt struct {
		Nonce  string          `json:"nonce"`
		Checks map[string]bool `json:"checks"`
	}
	for {
		ok, err := recoveryBrowserRead(filepath.Join(dir, "complete.json"), &receipt)
		if err != nil {
			t.Fatal("receipt rejected")
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("browser deadline expired")
		case <-time.After(250 * time.Millisecond):
		}
	}
	if receipt.Nonce != nonce || len(receipt.Checks) != len(checks) {
		t.Fatal("receipt binding mismatch")
	}
	for _, k := range checks {
		if !receipt.Checks[k] {
			t.Fatal("browser check missing")
		}
	}
	for _, password := range []string{old, next} {
		if _, err := s.Login(ctx, login.User.Email, password); err != auth.ErrUnauthorized {
			t.Fatal("prior password accepted or validation unavailable")
		}
	}
	if _, err := s.Authenticate(ctx, login.SessionToken); err != auth.ErrUnauthorized {
		t.Fatal("original session survived")
	}
	if _, err := s.Authenticate(ctx, other.SessionToken); err != nil {
		t.Fatal("other session changed")
	}
	if _, err := s.Login(ctx, otherEmail, old); err != nil {
		t.Fatal("other password changed")
	}
	var stale int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM auth_sessions WHERE user_id=$1 AND revoked_at IS NULL AND created_at <= (SELECT max(created_at) FROM auth_password_changes WHERE user_id=$1 AND method='local_administrator')`, login.User.ID).Scan(&stale); err != nil || stale != 0 {
		t.Fatal("pre-recovery session remains active")
	}
	if _, err := s.Login(ctx, login.User.Email, recovered); err != nil {
		t.Fatal("recovered login failed")
	}
	var self, local int
	if db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE method='self_service'),count(*) FILTER(WHERE method='local_administrator') FROM auth_password_changes WHERE user_id=$1`, login.User.ID).Scan(&self, &local) != nil || self != 1 || local != 1 {
		t.Fatal("audit mismatch")
	}
	var after string
	if db.QueryRowContext(ctx, `SELECT COALESCE(json_agg(m ORDER BY project_id,user_id)::text,'[]') FROM project_memberships m`).Scan(&after) != nil || after != membershipsBefore {
		t.Fatal("memberships changed")
	}
	result["completed"] = true
	result["checks"] = receipt.Checks
	result["audit_self_service"] = self
	result["audit_local_administrator"] = local
	result["memberships_preserved"] = true
	result["other_user_preserved"] = true
}
