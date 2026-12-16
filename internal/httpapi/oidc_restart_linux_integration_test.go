//go:build integration && linux

package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

// The subprocess has a minimal environment. Require every target field in
// the URL itself, before pgx can apply any environment or service defaults.
// Only the test sets search_path and application_name.
func oidcRestartURL(dsn string) *url.URL {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") ||
		u.User.Username() == "" || u.EscapedPath() != "/shapebox_test" || u.Fragment != "" ||
		(u.RawQuery != "" && u.RawQuery != "sslmode=disable") {
		return nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") ||
		u.Host != net.JoinHostPort(u.Hostname(), strconv.FormatUint(port, 10)) {
		return nil
	}
	return u
}

func TestOIDCRestartDatabaseGuard(t *testing.T) {
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGHOST", "127.0.0.1")
	t.Setenv("PGPORT", "5444")
	t.Setenv("PGDATABASE", "shapebox_test")
	for _, dsn := range []string{
		"postgres://test@127.0.0.1:5444/shapebox_test",
		"postgresql://test@[::1]:5444/shapebox_test?sslmode=disable",
	} {
		if oidcRestartURL(dsn) == nil {
			t.Errorf("valid URL rejected %s", dsn)
		}
	}
	for _, dsn := range []string{
		"postgres://127.0.0.1:5444/shapebox_test",
		"postgres://test@:5444/shapebox_test",
		"postgres://test@127.0.0.1/shapebox_test",
		"postgres://test@127.0.0.1:0/shapebox_test",
		"postgres://test@127.0.0.1:65536/shapebox_test",
		"postgres://test@127.0.0.1:5444/",
		"postgres://test@127.0.0.1:5444/other",
		"postgres://test@localhost:5444/shapebox_test",
		"postgres://test@other.example:5444/shapebox_test",
		"postgres://test@127.0.0.1:5444,other.example:5444/shapebox_test",
		"postgres://test@127.0.0.1:5444/shapebox_test?port=5555",
		"postgres://test@127.0.0.1:5444/shapebox_test?service=other",
		"postgres://test@127.0.0.1:5444/shapebox_test?sslmode=disable&host=other.example",
	} {
		if oidcRestartURL(dsn) != nil {
			t.Errorf("accepted incomplete or overridden URL %s", dsn)
		}
	}
}

// Use the same database isolation, TLS and process cleanup for both
// crash fixtures. Only the test can set the child's configuration.
func restartProcessFixture(t *testing.T, bin string) (*sql.DB, context.Context, config.Config, *http.Client, func(string, []byte) string) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	u := oidcRestartURL(dsn)
	if u == nil || !filepath.IsAbs(bin) {
		t.Fatal("explicit user, loopback host, port, shapebox_test database and absolute binary path required")
	}
	// Ignore ambient pgx settings in the fixture too, including PGSERVICE
	// and PGOPTIONS. t.Setenv restores them after this nonparallel test.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") {
			t.Setenv(key, "")
		}
	}
	pg, err := pgx.ParseConfig(dsn)
	if err != nil || !oidcBrowserDatabaseAllowed(pg) || pg.Host != u.Hostname() || pg.User != u.User.Username() || strconv.Itoa(int(pg.Port)) != u.Port() {
		t.Fatal("unexpected parent database configuration")
	}
	db, ctx := httpDatabase(t)
	var schema string
	if db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema) != nil || !strings.HasPrefix(schema, "http_test_") {
		t.Fatal("isolated schema required")
	}
	query := u.Query()
	query.Set("search_path", schema)
	query.Set("application_name", schema)
	u.RawQuery = query.Encode()
	childPG, err := pgx.ParseConfig(u.String())
	if err != nil || !oidcBrowserDatabaseAllowed(childPG) || childPG.Host != pg.Host || childPG.Port != pg.Port ||
		childPG.User != pg.User || childPG.Database != pg.Database || childPG.RuntimeParams["search_path"] != schema {
		t.Fatal("unexpected child database configuration")
	}
	work := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(work, name)
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("fixture write failed")
		}
		return path
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if ln.Close() != nil {
		t.Fatal("release port")
	}
	origin := "https://" + addr
	cert, key, roots := oidcRestartTLS(t)
	cfg := config.Config{
		Listen: addr, ExternalOrigin: origin, DatabaseURLFile: write("db", []byte(u.String())),
		TLSCertFile: write("tls.pem", cert), TLSKeyFile: write("tls.key", key),
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.CheckRedirect = noRedirect
	return db, ctx, cfg, client, write
}

func restartProcess(t *testing.T, ctx context.Context, bin, path string, client *http.Client, ready string, env ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, "--config", path)
	cmd.Env = append([]string{"GOMAXPROCS=2"}, env...)
	if cmd.Start() != nil {
		t.Fatal("start control plane")
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		resp, e := client.Get(ready)
		if e == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return cmd
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("control plane did not become ready")
	return nil
}

// The issuer and database outlive the first control-plane process. No session
// cookie or flow state is handed to the replacement outside the normal callback.
func TestOIDCPendingProcessRestart(t *testing.T) {
	bin := os.Getenv("SHAPEBOX_TEST_OIDC_CONTROL_PLANE")
	if bin == "" {
		t.Skip("supply a locally built Linux control plane")
	}
	db, ctx, cfg, client, write := restartProcessFixture(t, bin)
	origin := cfg.ExternalOrigin
	secret := rand.Text()
	idp, exchanges := oidcFixtureIssuer(t, origin+"/v1/oidc/callback", secret, rand.Text)
	defer idp.Close()
	issuerCA := write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}))
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil || svc.IssueBootstrap(ctx, bootstrap, time.Minute) != nil {
		t.Fatal("issue bootstrap")
	}
	login, err := svc.RedeemBootstrap(ctx, bootstrap, "restart@example.test", rand.Text(), "Restart")
	if err != nil || svc.BindOIDC(ctx, idp.URL, "fixture-subject", login.User.Email) != nil {
		t.Fatal("seed account")
	}

	cfg.OIDC = &config.OIDCConfig{Issuer: idp.URL, ClientID: "fixture-client", ClientSecretFile: write("secret", []byte(secret))}
	raw, err := json.Marshal(cfg)
	if err != nil || cfg.Validate() != nil {
		t.Fatal("fixture configuration")
	}
	path := write("config.json", raw)
	idp.Client().CheckRedirect = client.CheckRedirect
	idp.Client().Timeout = 5 * time.Second
	start := func() *exec.Cmd {
		return restartProcess(t, ctx, bin, path, client, origin+"/v1/oidc/config", "SSL_CERT_FILE="+issuerCA)
	}
	flowCount := func(want int) {
		var n int
		if db.QueryRowContext(ctx, "SELECT count(*) FROM auth_oidc_flows").Scan(&n) != nil || n != want {
			t.Fatalf("expected %d outstanding flows", want)
		}
	}
	get := func(target string, cookie *http.Cookie) *http.Response {
		req, e := http.NewRequestWithContext(ctx, "GET", target, nil)
		if e != nil {
			t.Fatal("invalid request URL")
		}
		req.AddCookie(cookie)
		res, e := client.Do(req)
		if e != nil {
			t.Fatal("request failed")
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}
	begin := func() (string, *http.Cookie) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "POST", origin+"/v1/oidc/start", strings.NewReader("{}"))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		r, err := client.Do(req)
		if err != nil {
			t.Fatal("OIDC start")
		}
		defer r.Body.Close()
		var reply map[string]string
		if r.StatusCode != 200 || json.NewDecoder(r.Body).Decode(&reply) != nil || len(r.Cookies()) != 1 || r.Cookies()[0].Name != oidcBrowserCookie {
			t.Fatalf("unexpected start %d", r.StatusCode)
		}
		browser := r.Cookies()[0]
		authorize := reply["authorization_url"]
		if !strings.HasPrefix(authorize, idp.URL+"/authorize?") {
			t.Fatal("unexpected issuer")
		}
		page, err := idp.Client().Get(authorize)
		if err != nil {
			t.Fatal("authorization failed")
		}
		defer page.Body.Close()
		html, err := io.ReadAll(io.LimitReader(page.Body, 4096))
		match := regexp.MustCompile(`name="code" value="([^"]+)"`).FindSubmatch(html)
		if err != nil || len(match) != 2 {
			t.Fatal("missing consent form")
		}
		consent, _ := http.NewRequestWithContext(ctx, "POST", idp.URL+"/consent", strings.NewReader(url.Values{"code": {string(match[1])}}.Encode()))
		consent.Header.Set("Origin", idp.URL)
		consent.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		redirect, err := idp.Client().Do(consent)
		if err != nil {
			t.Fatal("consent failed")
		}
		redirect.Body.Close()
		callback := redirect.Header.Get("Location")
		if redirect.StatusCode != 303 || !strings.HasPrefix(callback, origin+"/v1/oidc/callback?") {
			t.Fatal("missing callback")
		}
		return callback, browser
	}
	first := start()
	// One flow is already consumed, a second is waiting for its callback.
	used, oldCookie := begin()
	prior := get(used, oldCookie)
	if prior.StatusCode != 303 || prior.Header.Get("Location") != "/" || exchanges.Load() != 1 {
		t.Fatal("first login failed")
	}
	prior.Body.Close()
	flowCount(0)
	callback, browser := begin()
	flowCount(1)
	if exchanges.Load() != 1 || first.Process.Kill() != nil || first.Wait() == nil || first.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("first control plane must die before the pending exchange")
	}
	flowCount(1)
	second := start()
	if first.Process.Pid == second.Process.Pid {
		t.Fatal("expected a fresh process")
	}
	flowCount(1)
	refuse := func(target string, cookie *http.Cookie) {
		t.Helper()
		before := exchanges.Load()
		replay := get(target, cookie)
		if replay.StatusCode != 303 || replay.Header.Get("Location") != "/login#oidc-error" || len(replay.Cookies()) != 0 || exchanges.Load() != before {
			t.Fatal("callback replay")
		}
	}
	refuse(used, oldCookie)
	flowCount(1)
	accepted := get(callback, browser)
	if accepted.StatusCode != 303 || accepted.Header.Get("Location") != "/" || exchanges.Load() != 2 {
		t.Fatalf("callback after restart status %d, exchanges %d", accepted.StatusCode, exchanges.Load())
	}
	flowCount(0)
	var session *http.Cookie
	for _, c := range accepted.Cookies() {
		if c.Name == "__Host-shapebox" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("session missing")
	}
	current := get(origin+"/v1/session", session)
	var identity struct{ User struct{ ID, Email string } }
	if current.StatusCode != 200 || json.NewDecoder(current.Body).Decode(&identity) != nil || identity.User.ID != login.User.ID || identity.User.Email != login.User.Email {
		t.Fatal("wrong session after restart")
	}
	refuse(callback, browser)
	flowCount(0)
	if second.Process.Signal(syscall.SIGTERM) != nil || second.Wait() != nil {
		t.Fatal("replacement did not stop cleanly")
	}
}

func oidcRestartTLS(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), roots
}
