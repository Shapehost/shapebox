package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// countingConnector refuses every connection and counts the attempts, so a
// test can prove which requests reached the database.
type countingConnector struct{ n atomic.Int64 }

func (c *countingConnector) Connect(context.Context) (driver.Conn, error) {
	c.n.Add(1)
	return nil, errors.New("test database refuses connections")
}
func (c *countingConnector) Driver() driver.Driver { return countingDriver{c} }

type countingDriver struct{ c *countingConnector }

func (d countingDriver) Open(string) (driver.Conn, error) { return d.c.Connect(context.Background()) }

func limitedHandler(t *testing.T, l config.RequestLimits, cfg config.Config, nodes ...*enrollment.Store) (*Handler, *countingConnector, *fakeClock) {
	t.Helper()
	db := &countingConnector{}
	raw, err := New(auth.NewService(sql.OpenDB(db)), cfg, nodes...)
	if err != nil {
		t.Fatal(err)
	}
	h := raw.(*Handler)
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	h.limits = newRequestLimiter(l)
	h.limits.now = clock.now
	return h, db, clock
}

func loopbackConfig() config.Config {
	return config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
}

func browserRequest(method, path, remote, cookie string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Host = "127.0.0.1:8080"
	r.RemoteAddr = remote
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: cookie})
	}
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func refusal(t *testing.T, w *httptest.ResponseRecorder, scope string) {
	t.Helper()
	var body struct{ Error, Scope string }
	retry, _ := strconv.Atoi(w.Header().Get("Retry-After"))
	if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "rate_limited" || body.Scope != scope || retry < 1 {
		t.Fatalf("want typed %s refusal, got %d %q Retry-After=%q", scope, w.Code, w.Body.String(), w.Header().Get("Retry-After"))
	}
}

func smallLimits() config.RequestLimits {
	l := config.DefaultRequestLimits()
	l.Client = ratelimit.Rate{Burst: 5, PerSecond: 1}
	l.AuthenticatedClient = ratelimit.Rate{Burst: 20, PerSecond: 5}
	l.User = ratelimit.Rate{Burst: 8, PerSecond: 2}
	l.AnonymousGlobal = ratelimit.Rate{Burst: 30, PerSecond: 10}
	l.AuthenticatedGlobal = ratelimit.Rate{Burst: 100, PerSecond: 50}
	l.Node = ratelimit.Rate{Burst: 4, PerSecond: 1}
	return l
}

func TestNewInstallsRequestLimiterAndValidatesProxies(t *testing.T) {
	raw, err := New(auth.NewService(&sql.DB{}), loopbackConfig())
	if err != nil {
		t.Fatal(err)
	}
	if h := raw.(*Handler); h.limits == nil || (testRequestLimits == nil && h.limits.limits != config.DefaultRequestLimits()) || len(h.forwarding.trusted) != 0 {
		t.Fatal("New must install the configured limiter and trust no proxy by default")
	}
	cfg := loopbackConfig()
	cfg.TrustedProxyCIDRs = []string{"0.0.0.0/0"}
	if _, err = New(auth.NewService(&sql.DB{}), cfg); err == nil {
		t.Fatal("trust-everyone proxy list accepted")
	}
	// An unvalidated configuration is refused with an error, not a panic.
	if testRequestLimits == nil {
		cfg = loopbackConfig()
		cfg.Limits = &config.RequestLimitsConfig{User: &config.RateConfig{}}
		if _, err = New(auth.NewService(&sql.DB{}), cfg); err == nil {
			t.Fatal("disabled user limit accepted")
		}
	}
}

// Anonymous requests are refused per address and by the global ceiling before
// any database access; health and readiness are never charged.
func TestBrowserLimitsRefuseTypedBeforeDatabase(t *testing.T) {
	h, db, clock := limitedHandler(t, smallLimits(), loopbackConfig())
	forged, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if w := serve(h, browserRequest("GET", "/v1/session", "192.0.2.1:1", forged)); w.Code == 429 {
			t.Fatal("burst refused early", i)
		}
	}
	reached := db.n.Load()
	if reached == 0 {
		t.Fatal("admitted forged cookies should authenticate")
	}
	for i := 0; i < 50; i++ {
		refusal(t, serve(h, browserRequest("GET", "/v1/session", "192.0.2.1:2", forged)), "client")
	}
	if db.n.Load() != reached {
		t.Fatal("refused requests reached the database", db.n.Load()-reached)
	}
	for i := 0; i < 100; i++ {
		if w := serve(h, browserRequest("GET", "/healthz", "192.0.2.1:3", "")); w.Code != 200 {
			t.Fatal("health check limited", w.Code)
		}
	}
	if !limitExempt(browserRequest("GET", "/readyz", "192.0.2.1:3", "")) || limitExempt(browserRequest("POST", "/healthz", "192.0.2.1:3", "")) || limitExempt(browserRequest("GET", "/app.js", "192.0.2.1:3", "")) {
		t.Fatal("exemptions must be exactly GET /healthz and GET /readyz")
	}
	// Another address is unaffected; static assets are charged too.
	if w := serve(h, browserRequest("GET", "/app.js", "198.51.100.9:1", "")); w.Code != 200 {
		t.Fatal("other address starved", w.Code)
	}
	// A distributed set exhausts only the global ceiling. The login page and
	// its assets have their own ceiling (login_page_limits.go) and stay served.
	for i := 0; i < 40; i++ {
		serve(h, browserRequest("GET", "/v1/projects", fmt.Sprintf("203.0.113.%d:1", i), ""))
	}
	refusal(t, serve(h, browserRequest("GET", "/v1/projects", "198.51.100.10:1", "")), "global")
	if w := serve(h, browserRequest("GET", "/app.js", "198.51.100.12:1", "")); w.Code != 200 {
		t.Fatal("login page asset refused by the anonymous global ceiling", w.Code)
	}
	// Credential routes are bounded by the login throttle's own ceiling, so an
	// anonymous flood does not also refuse every login.
	login := browserRequest("POST", "/v1/login", "198.51.100.10:1", "")
	login.Header.Set("Origin", "http://127.0.0.1:8080")
	login.Header.Set("Content-Type", "application/json")
	if w := serve(h, login); w.Code == 429 {
		t.Fatal("login refused by the anonymous global ceiling", w.Body.String())
	}
	// The OIDC callback completes an OIDC login, so it is a credential route
	// too (bounded by the login throttle in oidcRequest), unlike other GETs.
	if callback := browserRequest("GET", "/v1/oidc/callback?state=s&code=c", "198.51.100.11:1", ""); !credentialRoute(callback) || credentialRoute(browserRequest("POST", "/v1/oidc/callback", "198.51.100.11:1", "")) || credentialRoute(browserRequest("GET", "/v1/login", "198.51.100.11:1", "")) {
		t.Fatal("credential route classification")
	}
	if w := serve(h, browserRequest("GET", "/v1/oidc/callback?state=s&code=c", "198.51.100.11:1", "")); w.Code == 429 {
		t.Fatal("OIDC callback refused by the anonymous global ceiling", w.Body.String())
	}
	clock.advance(time.Second)
	if w := serve(h, browserRequest("GET", "/v1/projects", "198.51.100.10:1", "")); w.Code != 401 {
		t.Fatal("global ceiling did not refill", w.Code)
	}
}

// A password change revokes every session of the user, so every hint of the
// user is forgotten: a revoked (for example stolen) cookie must not stay
// recognized and drain the user's bucket on routes that never authenticate.
func TestForgetUserDropsEveryHintOfTheUser(t *testing.T) {
	h, _, _ := limitedHandler(t, smallLimits(), loopbackConfig())
	l := h.limits
	l.learn("victim-new", "victim")
	l.learn("victim-stolen", "victim")
	l.learn("other", "other")
	h.forgetUserSessions("victim")
	if len(l.hints) != 1 {
		t.Fatal("hints left", len(l.hints))
	}
	for i := 0; i < 50; i++ {
		serve(h, browserRequest("GET", "/app.js", "198.51.100.66:1", "victim-stolen"))
	}
	if l.users.Tokens("victim", h.limits.now()) != smallLimits().User.Burst {
		t.Fatal("revoked cookie charged the user bucket")
	}
	if a, _, _, _ := l.admitBrowser(browserRequest("GET", "/app.js", "192.0.2.1:1", "other"), "shapebox-dev"); requestAdmission(a).user != "other" {
		t.Fatal("another user's hint was forgotten")
	}
}

// Revocation in one process does not invalidate another process's hints.
// Public traffic there must never extend the minute since authentication.
func TestDashboardHintExpiryAfterRemoteRevocation(t *testing.T) {
	local, _, clock := limitedHandler(t, smallLimits(), loopbackConfig())
	remote, _, _ := limitedHandler(t, smallLimits(), loopbackConfig())
	remote.limits.now = clock.now
	local.limits.learn("old", "user")
	remote.limits.learn("old", "user")
	local.forgetUserSessions("user")

	admit := func(l *requestLimiter, path, token, wantUser string) *http.Request {
		t.Helper()
		r, scope, _, ok := l.admitBrowser(browserRequest("GET", path, "192.0.2.1:1", token), "shapebox-dev")
		if !ok || requestAdmission(r).user != wantUser {
			t.Fatalf("unexpected admission for %s at %v: scope=%q user=%q", token, clock.now(), scope, requestAdmission(r).user)
		}
		return r
	}
	admit(local.limits, "/app.js", "old", "")
	l := remote.limits
	clock.advance(time.Minute - time.Nanosecond)
	admit(l, "/app.js", "old", "user")
	clock.advance(time.Nanosecond)
	before := l.users.Tokens("user", clock.now())
	admit(l, "/app.js", "old", "")
	if l.users.Tokens("user", clock.now()) != before {
		t.Fatal("expired hint charged the user bucket")
	}

	fresh := admit(l, "/v1/session", "new", "")
	if _, ok := l.admitPrincipal(fresh, "new", "user"); !ok {
		t.Fatal("fresh session refused")
	}
	admit(l, "/app.js", "new", "user")
	admit(l, "/app.js", "old", "")
	if l.users.Tokens("user", clock.now()) != before-2 {
		t.Fatal("expected only the two fresh session requests to charge the user")
	}
}

// A recognized session is charged to its user and the authenticated ceiling,
// so a distributed anonymous flood cannot refuse it; one user is capped across
// all of its addresses; an unknown cookie is never recognized.
func TestRecognizedSessionsSurviveAnonymousFlood(t *testing.T) {
	h, _, clock := limitedHandler(t, smallLimits(), loopbackConfig())
	l := h.limits
	l.learn("alice-token", "alice")
	l.learn("mallory-token", "mallory")
	for i := 0; i < 5000; i++ {
		serve(h, browserRequest("GET", "/v1/projects", fmt.Sprintf("198.18.%d.%d:1", i/250, i%250), "forged-"+strconv.Itoa(i)))
	}
	refusal(t, serve(h, browserRequest("GET", "/v1/projects", "192.0.2.50:1", "")), "global")
	for i := 0; i < 8; i++ {
		if w := serve(h, browserRequest("GET", "/app.js", "192.0.2.50:1", "alice-token")); w.Code != 200 {
			t.Fatal("recognized user refused during anonymous flood", i, w.Code, w.Body.String())
		}
	}
	refusal(t, serve(h, browserRequest("GET", "/app.js", "192.0.2.51:1", "alice-token")), "user")
	// Mallory rotating addresses is refused per user, not per address.
	admitted := 0
	for i := 0; i < 500; i++ {
		if serve(h, browserRequest("GET", "/app.js", fmt.Sprintf("203.0.113.%d:1", i%250), "mallory-token")).Code == 200 {
			admitted++
		}
	}
	if admitted != 8 {
		t.Fatal("one user exceeded its bucket across addresses", admitted)
	}
	clock.advance(time.Second)
	if w := serve(h, browserRequest("GET", "/app.js", "192.0.2.50:1", "alice-token")); w.Code != 200 {
		t.Fatal("alice not refilled", w.Code)
	}
	// Forgetting (logout, failed authentication) demotes to anonymous.
	for i := 0; i < 100; i++ {
		serve(h, browserRequest("GET", "/v1/projects", fmt.Sprintf("198.19.0.%d:1", i), ""))
	}
	l.forget("alice-token")
	refusal(t, serve(h, browserRequest("GET", "/v1/projects", "192.0.2.52:1", "alice-token")), "global")
	if l.anonClients.Len() > limitClientKeys || len(l.hints) != 1 {
		t.Fatal("limiter state", l.anonClients.Len(), len(l.hints))
	}
}

func TestAdmitPrincipalChargesAnonymousOnceAndLearns(t *testing.T) {
	l := newRequestLimiter(smallLimits())
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	l.now = clock.now
	anon, _, _, ok := l.admitBrowser(browserRequest("GET", "/v1/session", "192.0.2.1:1", "tok"), "shapebox-dev")
	if !ok || requestAdmission(anon).user != "" {
		t.Fatal("unknown cookie recognized")
	}
	if _, ok := l.admitPrincipal(anon, "tok", "u1"); !ok || l.users.Tokens("u1", clock.now()) != 7 {
		t.Fatal("anonymous admission must charge the user once")
	}
	recognized, _, _, ok := l.admitBrowser(browserRequest("GET", "/v1/session", "192.0.2.1:1", "tok"), "shapebox-dev")
	if !ok || requestAdmission(recognized).user != "u1" || l.users.Tokens("u1", clock.now()) != 6 {
		t.Fatal("learned session not recognized")
	}
	if _, ok := l.admitPrincipal(recognized, "tok", "u1"); !ok || l.users.Tokens("u1", clock.now()) != 6 {
		t.Fatal("recognized admission charged twice")
	}
	clock.advance(hintTTL)
	if again, _, _, _ := l.admitBrowser(browserRequest("GET", "/v1/session", "192.0.2.1:1", "tok"), "shapebox-dev"); requestAdmission(again).user != "" {
		t.Fatal("hint outlived its TTL")
	}
	for i := 0; i < 3*hintKeys; i++ {
		l.learn(strconv.Itoa(i), "u")
		if len(l.hints) > hintKeys {
			t.Fatal("hint set unbounded")
		}
	}
	// Two cookies are never recognized.
	r := browserRequest("GET", "/v1/session", "192.0.2.1:1", strconv.Itoa(3*hintKeys-1))
	r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: "x"})
	if two, _, _, _ := l.admitBrowser(r, "shapebox-dev"); requestAdmission(two).user != "" || requestAdmission(two).cookie {
		t.Fatal("duplicate cookies recognized")
	}
}

func TestForwardingDefaultIsDirectPeerAndRefusesHeaders(t *testing.T) {
	f := forwarding{}
	r := browserRequest("GET", "/", "192.0.2.7:1", "")
	if key, ok := f.client(r); !ok || key != "192.0.2.7" {
		t.Fatal(key, ok)
	}
	for _, header := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP"} {
		r := browserRequest("GET", "/", "192.0.2.7:1", "")
		r.Header.Set(header, "198.51.100.1")
		if _, ok := f.client(r); ok {
			t.Fatal("untrusted peer may not forward", header)
		}
	}
	// Even naming a trusted proxy does not help an untrusted peer.
	tf := forwarding{trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	r = browserRequest("GET", "/", "192.0.2.7:1", "")
	r.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")
	if _, ok := tf.client(r); ok {
		t.Fatal("spoofed chain from untrusted peer accepted")
	}
	h, _, _ := limitedHandler(t, smallLimits(), loopbackConfig())
	before := h.limits.anonClients.Len()
	r = browserRequest("GET", "/app.js", "192.0.2.7:1", "")
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	if w := serve(h, r); w.Code != 400 || !strings.Contains(w.Body.String(), "untrusted_forwarding") || h.limits.anonClients.Len() != before {
		t.Fatal("spoofed header not refused before charging", w.Code, w.Body.String())
	}
}

func TestForwardingTrustedProxyUsesRightmostUntrustedHop(t *testing.T) {
	f := forwarding{trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:ffff::/48")}}
	for _, c := range []struct {
		name, peer string
		xff        []string
		want       string
		ok         bool
	}{
		{"no header keys the proxy", "10.0.0.5:1", nil, "10.0.0.5", true},
		{"single hop", "10.0.0.5:1", []string{"198.51.100.1"}, "198.51.100.1", true},
		{"client-supplied left entries ignored", "10.0.0.5:1", []string{"203.0.113.66, 198.51.100.1"}, "198.51.100.1", true},
		{"trusted hops skipped", "10.0.0.5:1", []string{"198.51.100.1, 10.1.1.1 , 10.2.2.2"}, "198.51.100.1", true},
		{"multiple header lines", "10.0.0.5:1", []string{"203.0.113.66", "198.51.100.1, 10.1.1.1"}, "198.51.100.1", true},
		{"garbage left of client ignored", "10.0.0.5:1", []string{"not-an-ip, 198.51.100.1"}, "198.51.100.1", true},
		{"ports and brackets", "10.0.0.5:1", []string{"[2001:db8:1:2::9]:443"}, "2001:db8:1:2::/64", true},
		{"ipv6 client grouped by /64", "[2001:db8:ffff::1]:1", []string{"2001:db8:1:2::9"}, "2001:db8:1:2::/64", true},
		{"mapped ipv4 unmapped", "10.0.0.5:1", []string{"::ffff:198.51.100.1"}, "198.51.100.1", true},
		{"all trusted uses leftmost", "10.0.0.5:1", []string{"10.3.3.3, 10.4.4.4"}, "10.3.3.3", true},
		{"malformed rightmost refused", "10.0.0.5:1", []string{"198.51.100.1, bogus"}, "", false},
		{"zone on trusted hop refused", "10.0.0.5:1", []string{"198.51.100.1, 2001:db8:ffff::1%junk text"}, "", false},
		{"zone with port refused", "10.0.0.5:1", []string{"[2001:db8:1::1%eth0]:443"}, "", false},
		{"zone left of client ignored", "10.0.0.5:1", []string{"2001:db8::1%eth0, 198.51.100.1"}, "198.51.100.1", true},
		{"empty entry refused", "10.0.0.5:1", []string{"198.51.100.1,"}, "", false},
		{"empty header refused", "10.0.0.5:1", []string{""}, "", false},
		{"too many trusted hops refused", "10.0.0.5:1", []string{strings.Repeat("10.9.9.9,", maxForwardedHops) + "10.9.9.9"}, "", false},
	} {
		r := browserRequest("GET", "/", c.peer, "")
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if key, ok := f.client(r); ok != c.ok || key != c.want {
			t.Errorf("%s: got %q %v want %q %v", c.name, key, ok, c.want, c.ok)
		}
	}
	// Forwarded and X-Real-IP are not interpreted from a trusted peer.
	r := browserRequest("GET", "/", "10.0.0.5:1", "")
	r.Header.Set("Forwarded", "for=198.51.100.1")
	r.Header.Set("X-Real-IP", "198.51.100.1")
	if key, ok := f.client(r); !ok || key != "10.0.0.5" {
		t.Fatal("non-XFF forwarding header interpreted", key, ok)
	}
}

// The login throttle keys addresses through the same resolution.
func TestLoginThrottleKeysForwardedClient(t *testing.T) {
	cfg := loopbackConfig()
	cfg.TrustedProxyCIDRs = []string{"127.0.0.0/8"}
	h, _, _ := limitedHandler(t, config.DefaultRequestLimits(), cfg)
	login := func(client string) int {
		r := httptest.NewRequest("POST", "/v1/login", strings.NewReader(`{"email":"x@example.test","password":"p"}`))
		r.Host, r.RemoteAddr = "127.0.0.1:8080", "127.0.0.1:5000"
		r.Header.Set("Origin", cfg.ExternalOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-For", client)
		return serve(h, r).Code
	}
	for i := 0; i < int(loginClient.burst); i++ {
		login(fmt.Sprintf("198.51.100.%d", i))
	}
	// Each forwarded client has its own login bucket; the proxy is not one client.
	if h.login.clients.m["198.51.100.0"] == nil || h.login.clients.m["127.0.0.1"] != nil {
		t.Fatal("login throttle not keyed by the forwarded client", len(h.login.clients.m))
	}
}

func nodeLeaf(id string) *x509.Certificate {
	u, _ := url.Parse("spiffe://shapebox/nodes/" + id)
	return &x509.Certificate{URIs: []*url.URL{u}, Raw: []byte("leaf-" + id)}
}

func nodeRequest(path string, leaf *x509.Certificate) *http.Request {
	r := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
	r.Host, r.RemoteAddr = "console.example.test", "192.0.2.200:1"
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{}
	if leaf != nil {
		r.TLS.PeerCertificates = []*x509.Certificate{leaf}
		r.TLS.VerifiedChains = [][]*x509.Certificate{{leaf}}
	}
	return r
}

// Verified node routes are charged per node identity, not per address or
// against browser ceilings; node routes without a verified chain are charged
// as anonymous browser requests.
func TestNodeRoutesLimitedPerNodeIdentity(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.test", DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	h, db, clock := limitedHandler(t, smallLimits(), cfg, enrollment.NewStore(nil, nil))
	a, b := nodeLeaf("node-a"), nodeLeaf("node-b")
	for i := 0; i < 4; i++ {
		if w := serve(h, nodeRequest("/v1/nodes/commands/lifecycle-priority", a)); w.Code != 404 {
			t.Fatal("node burst refused early", i, w.Code, w.Body.String())
		}
	}
	refusal(t, serve(h, nodeRequest("/v1/nodes/commands/lifecycle-priority", a)), "node")
	// Same address, another node: unaffected. Browser buckets untouched.
	if w := serve(h, nodeRequest("/v1/nodes/commands/lifecycle-priority", b)); w.Code != 404 {
		t.Fatal("node b starved by node a", w.Code)
	}
	if h.limits.anonClients.Len() != 0 || h.limits.nodes.Len() != 2 {
		t.Fatal("node traffic charged browser buckets", h.limits.anonClients.Len(), h.limits.nodes.Len())
	}
	// Node sockets are charged after the certificate checks and before the
	// database identity check; sockets and API routes share the node bucket.
	clock.advance(10 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.terminalBroker, h.terminalContext = terminalrelay.New(ctx), ctx
	h.machines = machines.NewStore(sql.OpenDB(db))
	socket := func() *httptest.ResponseRecorder {
		r := nodeRequest("/v1/nodes/terminal-relay", a)
		r.Method, r.Body = "GET", http.NoBody
		r.Header.Del("Content-Type")
		r.Header.Set("Sec-WebSocket-Protocol", "shapebox-node-terminal-v1")
		return serve(h, r)
	}
	for i := 0; i < 4; i++ {
		if w := socket(); w.Code != 401 {
			t.Fatal("node socket within burst", w.Code, w.Body.String())
		}
	}
	validated := db.n.Load()
	refusal(t, socket(), "node")
	refusal(t, serve(h, nodeRequest("/v1/nodes/commands/next", a)), "node")
	if db.n.Load() != validated {
		t.Fatal("refused node socket reached the database")
	}
	// Without a verified chain the same paths are anonymous browser traffic.
	for i := 0; i < 5; i++ {
		serve(h, nodeRequest("/v1/nodes/heartbeat", nil))
	}
	refusal(t, serve(h, nodeRequest("/v1/nodes/heartbeat", nil)), "client")
	if db.n.Load() != validated {
		t.Fatal("refused node requests reached the database")
	}
	// Redeem keeps its own throttle, independent of browser floods.
	if nodeLimited(nodeRequest("/v1/node-enrollments/redeem", a)) || !isRedeemRoute("/v1/node-certificate-recoveries/redeem") {
		t.Fatal("redeem classification")
	}
	if nodeIdentity(&x509.Certificate{Raw: []byte("x")}) == nodeIdentity(&x509.Certificate{Raw: []byte("y")}) || nodeIdentity(a) != "node:node-a" {
		t.Fatal("node identity")
	}
}

func TestNodeRelaySharesRefuseTypedAndRelease(t *testing.T) {
	l := newRequestLimiter(config.DefaultRequestLimits())
	slots := make(chan struct{}, 16)
	var releases []func()
	for i := 0; i < 8; i++ {
		release, _, ok := l.acquireNodeRelay("desktop-data", slots, "node:a")
		if !ok {
			t.Fatal("share refused early", i)
		}
		releases = append(releases, release)
	}
	if _, scope, ok := l.acquireNodeRelay("desktop-data", slots, "node:a"); ok || scope != scopeNode {
		t.Fatal("node exceeded its share", scope)
	}
	// Shares are per pool.
	other := make(chan struct{}, 16)
	if release, _, ok := l.acquireNodeRelay("desktop-control", other, "node:a"); !ok {
		t.Fatal("share leaked across pools")
	} else {
		release()
	}
	for i := 0; i < 8; i++ {
		release, _, ok := l.acquireNodeRelay("desktop-data", slots, "node:b")
		if !ok {
			t.Fatal("second node refused", i)
		}
		releases = append(releases, release)
	}
	if _, scope, ok := l.acquireNodeRelay("desktop-data", slots, "node:c"); ok || scope != streamlimit.ScopeGlobal {
		t.Fatal("global bound", scope)
	}
	if l.relayHolders() != 2 || len(slots) != 16 {
		t.Fatal("accounting", l.relayHolders(), len(slots))
	}
	for _, release := range releases {
		release()
		release()
	}
	if l.relayHolders() != 0 || len(slots) != 0 {
		t.Fatal("release leaked", l.relayHolders(), len(slots))
	}
	tiny := make(chan struct{}, 1)
	if release, _, ok := l.acquireNodeRelay("x", tiny, "node:a"); !ok {
		t.Fatal("share must round up to one slot")
	} else {
		release()
	}
}

// Node relay refusals through the handler are typed and keep the pool codes.
func TestNodeRelayRefusalThroughHandlerIsTyped(t *testing.T) {
	h := &Handler{limits: newRequestLimiter(config.DefaultRequestLimits())}
	slots := make(chan struct{}, 2)
	w := httptest.NewRecorder()
	release, ok := h.acquireRelay(w, "preview-data", "preview_capacity", slots, nodeLeaf("a"))
	if !ok {
		t.Fatal("first slot refused")
	}
	defer release()
	w = httptest.NewRecorder()
	if _, ok := h.acquireRelay(w, "preview-data", "preview_capacity", slots, nodeLeaf("a")); ok {
		t.Fatal("share not enforced")
	}
	var body struct{ Error, Scope string }
	if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "preview_capacity" || body.Scope != "node" || w.Header().Get("Retry-After") == "" {
		t.Fatal("untyped relay refusal", w.Code, w.Body.String())
	}
}

// Every node literal the authorization matrix finds in the dispatcher sources
// is classified for per-node limiting (or as a redeem route), and no browser
// matrix route is: node agents never fall into browser buckets and browser
// routes never escape them.
func TestRequestLimitClassificationMatchesAuthzMatrix(t *testing.T) {
	nodes := authzNodePaths(t)
	if len(nodes) < 100 {
		t.Fatal("matrix node paths", len(nodes))
	}
	for _, p := range nodes {
		if authzNodeRedeemPaths[p] {
			if !isRedeemRoute(p) || !isMachineRoute(p) {
				t.Errorf("redeem route %s not classified", p)
			}
			continue
		}
		if !(isMachineRoute(p) || isNodeSocketRoute(p)) || !nodeLimited(nodeRequest(p, nodeLeaf("n"))) {
			t.Errorf("node route %s escapes per-node limiting", p)
		}
	}
	for p := range authzNodeSockets {
		if !isNodeSocketRoute(p) {
			t.Errorf("node socket %s not classified", p)
		}
	}
	for _, route := range authzRoutes {
		path := strings.NewReplacer("{project}", "p", "{machine}", "m", "{id}", "i", "{op}", "o", "{user}", "u", "{node}", "n", "{policy}", "x").Replace(route.Path)
		if nodeLimited(nodeRequest(path, nodeLeaf("n"))) || isRedeemRoute(path) {
			t.Errorf("browser route %s classified as node route", route.name())
		}
	}
}

// Recognized-client login reserve: a distributed set that exhausts the global
// login ceiling cannot lock out a returning user on a known address, while an
// unrecognized address or an unknown account gets the ordinary refusal.
func TestLoginReserveAdmitsRecognizedPairsOnly(t *testing.T) {
	th, clock := testLoginThrottle()
	victim := emailThrottleKey("victim@example.test")
	home := requestFrom("192.0.2.10:1")
	th.recognize(victim, home)
	for i := 0; i < 500; i++ {
		th.admitClient(requestFrom(fmt.Sprintf("198.18.%d.%d:1", i/250, i%250)))
	}
	ok, deferred := th.admitLoginClient(home)
	if ok || !deferred {
		t.Fatal("global ceiling not exhausted", ok, deferred)
	}
	if !th.admitLoginAccount(victim, home, deferred) {
		t.Fatal("recognized pair refused during flood")
	}
	away := requestFrom("203.0.113.10:1")
	if _, d := th.admitLoginClient(away); th.admitLoginAccount(victim, away, d) {
		t.Fatal("victim's identifier from an unknown address used the reserve")
	}
	if _, d := th.admitLoginClient(requestFrom("192.0.2.10:2")); th.admitLoginAccount(emailThrottleKey("nobody@example.test"), home, d) {
		t.Fatal("unknown account used the reserve")
	}
	// The reserve is bounded even for a recognized pair (rotating the client
	// key is impossible: the pair includes it), and the account bucket still applies.
	admitted := 0
	for i := 0; i < 50; i++ {
		th.clients.m = map[string]*tokenBucket{}
		if _, d := th.admitLoginClient(home); th.admitLoginAccount(victim, home, d) {
			admitted++
		}
	}
	if admitted >= int(loginAccount.burst) {
		t.Fatal("account bucket bypassed through the reserve", admitted)
	}
	clock.advance(recognizedTTL)
	if _, d := th.admitLoginClient(home); d && th.recognized[recognizedKey(victim, requestClient(home))].After(clock.now()) {
		t.Fatal("recognition outlived its TTL")
	}
	for i := 0; i < recognizedKeys+100; i++ {
		th.recognize(fmt.Sprint("acct-", i), home)
	}
	if len(th.recognized) > recognizedKeys {
		t.Fatal("recognized set unbounded", len(th.recognized))
	}
}
