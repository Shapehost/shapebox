package httpapi

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

var (
	pageReference  = regexp.MustCompile(`(?:src|href)="(/[^"]*)"`)
	pageModule     = regexp.MustCompile(`<script type="module" src="(/[^"]+)"`)
	moduleImport   = regexp.MustCompile(`(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|import\s*\(?\s*['"]([^'"]+)['"]`)
	loginPageProbe = []string{"/v1/oidc/config", "/v1/session"}
)

// Keep the full graph, including lazy desktop modules, in the burst and
// integration load tests. This is intentionally larger than a cold sign-in.
func loginPagePaths(t testing.TB, get func(path string) (int, string)) []string {
	return dashboardPaths(t, get, true)
}

func dashboardPaths(t testing.TB, get func(path string) (int, string), includeLazy bool) []string {
	t.Helper()
	seen := map[string]bool{"/": true, "/favicon.ico": true}
	for _, m := range pageReference.FindAllStringSubmatch(page, -1) {
		seen[m[1]] = true
	}
	var queue []string
	for _, m := range pageModule.FindAllStringSubmatch(page, -1) {
		queue = append(queue, m[1])
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		code, body := get(p)
		if code != 200 {
			t.Fatalf("module %s: %d", p, code)
		}
		for _, m := range moduleImport.FindAllStringSubmatch(body, -1) {
			if !includeLazy && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(m[0], "import")), "(") {
				continue
			}
			spec := m[1] + m[2]
			if !strings.HasPrefix(spec, "/") {
				spec = path.Join(path.Dir(p), spec)
			}
			if !seen[spec] {
				seen[spec] = true
				queue = append(queue, spec)
			}
		}
		seen[p] = true
	}
	out := make([]string, 0, len(seen)+len(loginPageProbe))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return append(out, loginPageProbe...)
}

func generousLimits() config.RequestLimits {
	l := config.DefaultRequestLimits()
	big := ratelimit.Rate{Burst: 100000, PerSecond: 100000}
	l.Client, l.AnonymousGlobal, l.LoginPageGlobal = big, big, big
	return l
}

// Every path the login page needs is in the login page class and is served
// from memory: zero database connections for the whole page, the probes and
// a forged cookie on an asset. One page load fits every budget it is charged
// to, so a browser is never refused part of its own page load by them.
func TestLoginPageAssetsCoverTheWholePageWithoutDatabase(t *testing.T) {
	h, db, _ := limitedHandler(t, generousLimits(), loopbackConfig())
	paths := loginPagePaths(t, func(p string) (int, string) {
		w := serve(h, browserRequest("GET", p, "192.0.2.200:1", ""))
		return w.Code, w.Body.String()
	})
	if len(paths) < 60 {
		t.Fatal("login page graph too small, crawler broken?", len(paths))
	}
	for _, p := range paths {
		r := browserRequest("GET", p, "192.0.2.201:1", "")
		if !loginPageRoute(r, h.cookie) {
			t.Errorf("%s is not in the login page class", p)
		}
		w := serve(h, r)
		want := 200
		switch p {
		case "/favicon.ico":
			want = 204
		case "/v1/session":
			want = 401
		}
		if w.Code != want {
			t.Errorf("%s: %d, want %d", p, w.Code, want)
		}
	}
	forged := browserRequest("GET", "/vendor/xterm.js", "192.0.2.201:1", "forged-session-token")
	if !loginPageRoute(forged, h.cookie) || serve(h, forged).Code != 200 {
		t.Error("asset with a forged cookie left the login page class")
	}
	if n := db.n.Load(); n != 0 {
		t.Fatalf("login page class touched the database %d times", n)
	}
	if n := h.shared.Calls(); n != 0 {
		t.Fatalf("login page class charged the shared PostgreSQL tier %d times", n)
	}
	d := config.DefaultRequestLimits()
	for name, burst := range map[string]float64{"client": d.Client.Burst, "login_page_global": d.LoginPageGlobal.Burst, "reserve share": loginPageReserveClient.Burst, "reserve": loginPageReserve.Burst} {
		if float64(len(paths)) > burst {
			t.Errorf("one login page load (%d requests) exceeds the %s burst %.0f", len(paths), name, burst)
		}
	}
	t.Logf("full dashboard graph including desktop: %d requests", len(paths))
}

// The class is defined by a list, not by the crawl: every listed path (also
// those the login page does not load, and noVNC paths that do not exist or
// try to leave the embedded tree) is in the class with a forged session
// cookie and is answered from memory. A listed path that fell through to the
// authenticated dispatcher would answer 401/503 after a database lookup, so
// the class could reach the database on the login page ceiling.
func TestLoginPageClassNeverReachesTheDatabase(t *testing.T) {
	h, db, _ := limitedHandler(t, generousLimits(), loopbackConfig())
	var paths []string
	for p := range loginPageAssets {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	paths = append(paths, loginPageAssetPrefix+"core/rfb.js", loginPageAssetPrefix+"missing.js", loginPageAssetPrefix, loginPageAssetPrefix+"../../v1/projects", loginPageAssetPrefix+"%2e%2e/%2e%2e/v1/session")
	for _, p := range paths {
		r := browserRequest("GET", "/", "192.0.2.202:1", "forged-session-token")
		u, err := url.Parse(p)
		if err != nil {
			t.Fatal(err)
		}
		r.URL, r.RequestURI = u, p
		if !loginPageRoute(r, h.cookie) {
			t.Errorf("%s (forged cookie) is not in the login page class", p)
			continue
		}
		w := serve(h, r)
		want := map[int]bool{200: true}
		switch {
		case p == "/favicon.ico":
			want = map[int]bool{204: true}
		case strings.HasPrefix(p, loginPageAssetPrefix) && p != loginPageAssetPrefix+"core/rfb.js":
			want = map[int]bool{404: true}
		}
		if !want[w.Code] {
			t.Errorf("%s (forged cookie): %d", p, w.Code)
		}
	}
	if n := db.n.Load(); n != 0 {
		t.Fatalf("login page class touched the database %d times", n)
	}
}

// Only the database-free login probes and assets are in the class: every
// other matrix route, a cookie on /v1/session, a query or another method is not.
func TestLoginPageClassExcludesDatabaseRoutes(t *testing.T) {
	cookie := "shapebox-dev"
	for _, route := range authzRoutes {
		p := strings.NewReplacer("{project}", "p", "{machine}", "m", "{id}", "i", "{op}", "o", "{user}", "u", "{node}", "n", "{policy}", "x").Replace(route.Path)
		in := loginPageRoute(browserRequest(route.Method, p, "192.0.2.1:1", ""), cookie)
		want := route.Method == "GET" && (p == "/v1/oidc/config" || p == "/v1/session")
		if in != want {
			t.Errorf("%s: login page class %v, want %v", route.name(), in, want)
		}
	}
	for _, r := range []*http.Request{
		browserRequest("GET", "/v1/session", "192.0.2.1:1", "token"),
		browserRequest("POST", "/app.js", "192.0.2.1:1", ""),
		browserRequest("GET", "/app.js?x=1", "192.0.2.1:1", ""),
		browserRequest("GET", "/v1/projects", "192.0.2.1:1", ""),
		browserRequest("GET", "/healthz", "192.0.2.1:1", ""),
	} {
		if loginPageRoute(r, cookie) {
			t.Errorf("%s %s classified as login page", r.Method, r.URL)
		}
	}
}

// An anonymous API flood cannot refuse the login page (separate ceiling). A
// login page flood exhausts login_page_global: a fresh address is then
// refused, a known address still loads the page from the reserve, each known
// address only up to its share and the reserve as a whole only up to its
// size. Neither class touches the database for page requests.
func TestLoginPageSurvivesAnonymousFloodWithKnownAddressReserve(t *testing.T) {
	l := smallLimits()
	l.Client = ratelimit.Rate{Burst: 1000, PerSecond: 1}
	l.AnonymousGlobal = ratelimit.Rate{Burst: 30, PerSecond: 1}
	l.LoginPageGlobal = ratelimit.Rate{Burst: 20, PerSecond: 1}
	h, db, _ := limitedHandler(t, l, loopbackConfig())
	forged := "forged-token-value"
	for i := 0; ; i++ {
		w := serve(h, browserRequest("GET", "/v1/projects", fmt.Sprintf("198.18.0.%d:1", i%250), forged))
		if w.Code == 429 {
			refusal(t, w, "global")
			break
		}
		if i > 100 {
			t.Fatal("anonymous ceiling never refused")
		}
	}
	apiDB := db.n.Load()
	for _, p := range []string{"/", "/app.js", "/v1/oidc/config", "/v1/session"} {
		if w := serve(h, browserRequest("GET", p, "203.0.113.1:1", "")); w.Code == 429 {
			t.Fatalf("login page %s refused during an anonymous API flood", p)
		}
	}
	// Login page flood from unknown addresses.
	attacker := 0
	for i := 0; ; i++ {
		w := serve(h, browserRequest("GET", "/vendor/xterm.js", fmt.Sprintf("198.19.0.%d:1", i%250), ""))
		if w.Code == 429 {
			refusal(t, w, "global")
			break
		}
		attacker++
	}
	if attacker > int(l.LoginPageGlobal.Burst)-4 {
		t.Fatalf("login page flood admitted %d beyond the ceiling", attacker)
	}
	refusal(t, serve(h, browserRequest("GET", "/", "203.0.113.2:1", "")), "global")
	// A known address (successful login before the flood) loads the page.
	known := "192.0.2.10:1"
	h.limits.recognizeClient(clientKey(known))
	for i := 0; i < int(loginPageReserveClient.Burst); i++ {
		if w := serve(h, browserRequest("GET", "/app.js", known, "")); w.Code != 200 {
			t.Fatalf("known address refused request %d during a login page flood: %d", i, w.Code)
		}
	}
	refusal(t, serve(h, browserRequest("GET", "/app.js", known, "")), "global")
	// The reserve never admits database routes, even for a known address.
	refusal(t, serve(h, browserRequest("GET", "/v1/projects", known, forged)), "global")
	// Known addresses together cannot take more than the reserve.
	admitted := int(loginPageReserveClient.Burst)
	for k := 0; k < 10; k++ {
		addr := fmt.Sprintf("192.0.2.%d:1", 20+k)
		h.limits.recognizeClient(clientKey(addr))
		for i := 0; i < int(loginPageReserveClient.Burst); i++ {
			if serve(h, browserRequest("GET", "/app.css", addr, "")).Code == 200 {
				admitted++
			}
		}
	}
	if admitted != int(loginPageReserve.Burst) || h.limits.pageReserved != uint64(admitted) {
		t.Fatalf("reserve admitted %d (counted %d), want exactly its burst %.0f", admitted, h.limits.pageReserved, loginPageReserve.Burst)
	}
	if db.n.Load() != apiDB {
		t.Fatal("login page requests touched the database")
	}
}

// A successful password login records its client address; the known set is
// bounded and expires.
func TestKnownClientsRecordedOnLoginAndBounded(t *testing.T) {
	l := newRequestLimiter(config.DefaultRequestLimits())
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	l.now = clock.now
	l.recognizeClient("192.0.2.1")
	if !l.knownClient("192.0.2.1") || l.knownClient("192.0.2.2") {
		t.Fatal("known set")
	}
	clock.advance(knownClientTTL)
	if l.knownClient("192.0.2.1") {
		t.Fatal("known address outlived its TTL")
	}
	for i := 0; i < knownClientKeys+100; i++ {
		l.recognizeClient(fmt.Sprint("addr-", i))
	}
	if len(l.known) > knownClientKeys {
		t.Fatal("known set unbounded", len(l.known))
	}
}

// OIDC reserve: with the global login ceiling exhausted, OIDC start is
// admitted only from known addresses, each up to its share, all together up
// to the reserve; a callback is admitted once per flow this process started.
// The decision takes no account input, so it cannot enumerate accounts.
func TestOIDCReserveAdmitsKnownAddressesAndStartedFlowsOnly(t *testing.T) {
	th, clock := testLoginThrottle()
	exhaust := func() {
		for i := 0; i < 500; i++ {
			th.admitClient(requestFrom(fmt.Sprintf("198.18.%d.%d:1", i/250, i%250)))
		}
		if th.global.tokens >= 1 {
			t.Fatal("global ceiling not exhausted")
		}
	}
	exhaust()
	if th.admitOIDCStart(requestFrom("203.0.113.1:1"), false) {
		t.Fatal("unknown address used the OIDC reserve")
	}
	home := requestFrom("192.0.2.10:1")
	admitted := 0
	for i := 0; i < 10; i++ {
		th.clients.m = map[string]*tokenBucket{}
		if th.admitOIDCStart(home, true) {
			admitted++
		}
	}
	if admitted != int(oidcReserveClient.burst) {
		t.Fatalf("one known address took %d reserve starts, want its share %.0f", admitted, oidcReserveClient.burst)
	}
	for k := 0; k < 10; k++ {
		for i := 0; i < 5; i++ {
			if th.admitOIDCStart(requestFrom(fmt.Sprintf("192.0.2.%d:%d", 20+k, i)), true) {
				admitted++
			}
		}
	}
	if admitted != int(oidcReserve.burst) {
		t.Fatalf("known addresses took %d reserve starts, want the reserve %.0f", admitted, oidcReserve.burst)
	}
	// Callbacks: one per started flow, never for an unknown binding.
	th.startedOIDC("browser-1")
	away := requestFrom("203.0.113.5:1")
	if th.admitOIDCCallback(away, "forged-binding") {
		t.Fatal("callback without a started flow admitted past the exhausted ceiling")
	}
	if !th.admitOIDCCallback(away, "browser-1") {
		t.Fatal("callback of a started flow refused")
	}
	if th.admitOIDCCallback(away, "browser-1") {
		t.Fatal("one started flow admitted two callbacks")
	}
	th.startedOIDC("browser-2")
	clock.advance(oidcPendingTTL)
	exhaust()
	if th.admitOIDCCallback(away, "browser-2") {
		t.Fatal("expired flow admitted")
	}
	for i := 0; i < oidcPendingKeys+100; i++ {
		th.startedOIDC(fmt.Sprint("flow-", i))
	}
	if len(th.oidcPending) > oidcPendingKeys {
		t.Fatal("pending flows unbounded", len(th.oidcPending))
	}
	// Default rates cannot fill the pending set within its TTL.
	if loginGlobal.burst+loginGlobal.rate*oidcPendingTTL.Seconds()+oidcReserve.burst+oidcReserve.rate*oidcPendingTTL.Seconds() > oidcPendingKeys {
		t.Fatal("pending set smaller than the admitted start rate")
	}
}

// End to end through the handler: a password login records its address, an
// OIDC start from that address is admitted from the reserve with the global
// login ceiling exhausted, and one from an unknown address is refused before
// any flow is created.
func TestOIDCStartReserveThroughHandler(t *testing.T) {
	h, _, _ := limitedHandler(t, generousLimits(), loopbackConfig())
	h.oidc = &oidcLogin{}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	h.login.now = clock.now
	h.login.global = tokenBucket{last: clock.t}
	start := func(remote string) int {
		r := browserRequest("POST", "/v1/oidc/start", remote, "")
		r.Body = http.NoBody
		r.Header.Set("Origin", "http://127.0.0.1:8080")
		r.Header.Set("Content-Type", "application/json")
		return serve(h, r).Code
	}
	if code := start("203.0.113.9:1"); code != 429 {
		t.Fatalf("unknown address with the ceiling exhausted: %d", code)
	}
	h.limits.recognizeClient(clientKey("192.0.2.10:1"))
	// Admitted: the request proceeds to body decoding (400 for an empty body)
	// instead of the 429 throttle refusal.
	if code := start("192.0.2.10:1"); code == 429 {
		t.Fatal("known address refused the OIDC reserve")
	}
}

func TestLoginPageDefersDesktopModules(t *testing.T) {
	h, _, _ := limitedHandler(t, generousLimits(), loopbackConfig())
	paths := dashboardPaths(t, func(p string) (int, string) {
		w := serve(h, browserRequest("GET", p, "192.0.2.200:1", ""))
		return w.Code, w.Body.String()
	}, false)
	for _, p := range paths {
		if strings.HasPrefix(p, loginPageAssetPrefix) {
			t.Errorf("sign-in fetched desktop module %s", p)
		}
	}
	if float64(2*len(paths)) > config.DefaultRequestLimits().Client.Burst {
		t.Fatalf("two cold sign-in pages exceed the default client burst: %d requests", 2*len(paths))
	}
	t.Logf("cold sign-in graph: %d requests", len(paths))
}
