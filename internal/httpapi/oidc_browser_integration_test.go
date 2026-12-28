//go:build integration

package httpapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/migrations"
)

// Match the combined runner's literal loopback requirement for every
// connection attempt, including pgx fallbacks.
func oidcBrowserDatabaseAllowed(c *pgx.ConnConfig) bool {
	literal := func(host string) bool { return host == "127.0.0.1" || host == "::1" }
	if c == nil || c.Database != "shapebox_test" || !literal(c.Host) {
		return false
	}
	for _, fallback := range c.Fallbacks {
		if !literal(fallback.Host) {
			return false
		}
	}
	return true
}

func TestOIDCBrowserDatabaseGuard(t *testing.T) {
	for _, tc := range []struct {
		dsn     string
		allowed bool
	}{
		{"postgres://127.0.0.1/shapebox_test", true},
		{"postgresql://test@[::1]:5432/shapebox_test?sslmode=disable", true},
		{"postgres://[::1]/shapebox_test", true},
		{"postgres://localhost/shapebox_test", false},
		{"postgres://[::1]/other", false},
		{"postgres://127.0.0.1,other.example/shapebox_test", false},
	} {
		cfg, err := pgx.ParseConfig(tc.dsn)
		if err != nil || oidcBrowserDatabaseAllowed(cfg) != tc.allowed {
			t.Errorf("unexpected database decision for %s", tc.dsn)
		}
	}
}

// Opt-in actual TLS issuer/code exchange. No injected token verifier or real IdP credentials.
func TestOIDCBrowserFixture(t *testing.T) {
	work := os.Getenv("SHAPEBOX_OIDC_BROWSER_DIR")
	if work == "" {
		t.Skip("private opt-in directory required")
	}
	if !filepath.IsAbs(work) || filepath.Clean(work) != work || recoveryBrowserPrivate(work, true) != nil {
		t.Fatal("unsafe fixture directory")
	}
	names := []string{"handoff.json", "ca.pem", "client-secret", "password", "stop.json"}
	for _, name := range append(names, "fixture-result.json") {
		if _, e := os.Lstat(filepath.Join(work, name)); !os.IsNotExist(e) {
			t.Fatal("prior fixture files")
		}
	}
	cfg, e := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if e != nil || !oidcBrowserDatabaseAllowed(cfg) {
		t.Fatal("isolated loopback database required")
	}
	ctx, cancel := browserFixtureContext(15 * time.Minute)
	defer cancel()
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	random := func() string {
		b := make([]byte, 32)
		if _, e := rand.Read(b); e != nil {
			t.Fatal("random failed")
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	schema := "oidc_browser_" + hex.EncodeToString([]byte(random())[:12])
	if _, e = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal("schema create failed")
	}
	// The fixture pool gets its own copy: stdlib.OpenDB copies ConnConfig
	// shallowly, so the admin pool would otherwise share RuntimeParams.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	completed := false
	defer func() {
		db.Close()
		clean, end := context.WithTimeout(context.Background(), 15*time.Second)
		defer end()
		_, drop := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE")
		removed := true
		for _, n := range names {
			if e := os.Remove(filepath.Join(work, n)); e != nil && !os.IsNotExist(e) {
				removed = false
			}
		}
		if e := recoveryBrowserWrite(filepath.Join(work, "fixture-result.json"), map[string]any{"completed": completed, "session_audit_verified": completed, "schema_cleanup_completed": drop == nil, "credential_cleanup_completed": removed}); e != nil || drop != nil || !removed {
			t.Error("fixture cleanup failed")
		}
	}()
	requireAdminUntagged(t, ctx, admin, schema)
	if e = migrations.Apply(ctx, db); e != nil {
		t.Fatal("migrations failed")
	}
	svc := auth.NewService(db)
	bootstrap, password, secret := random(), random(), random()
	if e = svc.IssueBootstrap(ctx, bootstrap, time.Minute); e != nil {
		t.Fatal("bootstrap issue failed")
	}
	login, e := svc.RedeemBootstrap(ctx, bootstrap, "oidc-browser@example.test", password, "OIDC browser lab")
	if e != nil {
		t.Fatal("bootstrap failed")
	}
	cp := httptest.NewUnstartedServer(nil)
	defer cp.Close()
	defer cp.Listener.Close()
	origin := "https://" + cp.Listener.Addr().String()
	redirect := origin + "/v1/oidc/callback"
	idp, exchanges := oidcFixtureIssuer(t, redirect, secret, random)
	defer idp.Close()
	issuer := idp.URL
	ca := filepath.Join(work, "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}), 0600); e != nil {
		t.Fatal("CA write failed")
	}
	t.Setenv("SSL_CERT_FILE", ca)
	if e = os.WriteFile(filepath.Join(work, "client-secret"), []byte(secret), 0600); e != nil {
		t.Fatal("secret write failed")
	}
	if e = os.WriteFile(filepath.Join(work, "password"), []byte(password), 0600); e != nil {
		t.Fatal("password write failed")
	}
	if e = svc.BindOIDC(ctx, issuer, "fixture-subject", login.User.Email); e != nil {
		t.Fatal("bind failed")
	}
	c := recoveryBrowserConfig(t, cp.Listener.Addr().String(), origin)
	c.OIDC = &config.OIDCConfig{Issuer: issuer, ClientID: "fixture-client", ClientSecretFile: filepath.Join(work, "client-secret")}
	handler, e := NewWithMachines(svc, c, enrollment.NewStore(db, nil), machines.NewStore(db))
	if e != nil {
		t.Fatal("handler failed")
	}
	cp.Config.Handler = handler
	cp.StartTLS()
	if e = recoveryBrowserWrite(filepath.Join(work, "handoff.json"), map[string]any{"origin": origin, "issuer": issuer, "ca_file": ca, "email": login.User.Email, "password_file": filepath.Join(work, "password"), "stop_file": filepath.Join(work, "stop.json")}); e != nil {
		t.Fatal("handoff failed")
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("browser fixture deadline")
		case <-ticker.C:
			var stop struct {
				Completed bool `json:"completed"`
			}
			ok, e := recoveryBrowserRead(filepath.Join(work, "stop.json"), &stop)
			if e != nil {
				t.Fatal("invalid stop receipt")
			}
			if ok {
				if !stop.Completed || exchanges.Load() != 1 {
					t.Fatal("expected one successful browser exchange")
				}
				// Compare browser logout with the committed session and its
				// ordered audit events. The bootstrap session is separate.
				var total, revoked, matched int
				if err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER(WHERE s.revoked_at IS NOT NULL),
                    count(*) FILTER(WHERE EXISTS (
                        SELECT 1 FROM audit_events a JOIN audit_events b ON b.seq>a.seq
                        WHERE a.action='auth.login' AND a.authn_method='oidc'
                          AND b.action='auth.logout' AND b.authn_method='session'
                          AND a.actor_id=s.user_id AND b.actor_id=s.user_id
                          AND a.auth_session_id=s.id AND b.auth_session_id=s.id
                          AND a.target_id=s.id AND b.target_id=s.id
                          AND a.outcome='succeeded' AND b.outcome='succeeded'))
                    FROM auth_sessions s WHERE s.user_id=$1 AND s.id<>$2`, login.User.ID, login.SessionID).Scan(&total, &revoked, &matched); err != nil || total != 1 || revoked != 1 || matched != 1 {
					t.Fatal("browser session or audit trail differs")
				}
				if _, err := svc.Authenticate(ctx, login.SessionToken); err != nil {
					t.Fatal("unrelated bootstrap session lost")
				}
				completed = true
				return
			}
		}
	}
}

func oidcFixtureIssuer(t *testing.T, redirect, secret string, random func() string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var exchanges atomic.Int32
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal("issuer key failed")
	}
	var issuer string
	var mu sync.Mutex
	codes := map[string]url.Values{}
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Consent is a same-origin POST; suppressing all referrers can serialize
		// its browser Origin as null. Preserve origin without exposing URL queries.
		w.Header().Set("Referrer-Policy", "strict-origin")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "fixture", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/authorize":
			if r.Method != "GET" {
				http.Error(w, "method", 405)
				return
			}
			q := r.URL.Query()
			if q.Get("client_id") != "fixture-client" || q.Get("redirect_uri") != redirect || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 43 || len(q.Get("nonce")) != 43 || len(q.Get("code_challenge")) != 43 {
				http.Error(w, "request", 400)
				return
			}
			code := random()
			mu.Lock()
			if len(codes) >= 32 {
				mu.Unlock()
				http.Error(w, "busy", 503)
				return
			}
			codes[code] = q
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>Test identity provider</title><h1>Test operator</h1><form method="post" action="/consent"><input type="hidden" name="code" value="%s"><button>Continue as test operator</button></form>`, html.EscapeString(code))
		case "/consent":
			if r.Method != "POST" || r.Header.Get("Origin") != issuer {
				http.Error(w, "origin", 403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			if r.ParseForm() != nil {
				http.Error(w, "form", 400)
				return
			}
			code := r.PostForm.Get("code")
			mu.Lock()
			q, ok := codes[code]
			mu.Unlock()
			if !ok {
				http.Error(w, "code", 400)
				return
			}
			http.Redirect(w, r, redirect+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), 303)
		case "/token":
			exchanges.Add(1)
			if r.Method != "POST" {
				http.Error(w, "method", 405)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if r.ParseForm() != nil {
				http.Error(w, "form", 400)
				return
			}
			client, credential, ok := r.BasicAuth()
			if !ok {
				client, credential = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
			}
			mu.Lock()
			q, exists := codes[r.PostForm.Get("code")]
			delete(codes, r.PostForm.Get("code"))
			mu.Unlock()
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !exists || client != "fixture-client" || credential != secret || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
				http.Error(w, "grant", 400)
				return
			}
			enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
			now := time.Now()
			body := enc(map[string]any{"alg": "RS256", "kid": "fixture", "typ": "JWT"}) + "." + enc(map[string]any{"iss": issuer, "sub": "fixture-subject", "aud": "fixture-client", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": q.Get("nonce"), "email": "irrelevant@example.test"})
			digest := sha256.Sum256([]byte(body))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				http.Error(w, "sign", 500)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"access_token": "fixture-unused", "token_type": "Bearer", "expires_in": 60, "id_token": body + "." + base64.RawURLEncoding.EncodeToString(signature)})
		default:
			http.NotFound(w, r)
		}
	}))
	issuer = "https://" + idp.Listener.Addr().String()
	idp.StartTLS()
	return idp, &exchanges
}
