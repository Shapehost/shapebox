package httpapi

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/ratelimit"
)

// Login page budget (M7-03).
//
// An unrecognized browser needs the login page, its stylesheets and scripts
// (with their module imports) and two probes (GET /v1/oidc/config, and GET
// /v1/session without a session cookie, answered 401) before it can submit
// the login form. All of them are answered from memory without any database
// access (TestLoginPageRoutesNeverTouchTheDatabase). They are charged to the
// client address as before, but then to their own login_page_global ceiling
// instead of anonymous_global, so a flood of database-backed anonymous
// requests cannot keep a browser from reaching the login form.
//
// A flood of the login page itself can exhaust login_page_global. Requests
// refused only by that ceiling are still admitted from a small fixed reserve
// when their client address completed a successful interactive login
// (password, bootstrap or OIDC) within knownClientTTL, with a per-address share
// of the reserve so one known address cannot drain it.
//
// No amplification: the class contains only database-free GET routes answered
// with constant content, the reserve admits nothing else, and neither the
// class nor the reserve learns session hints or touches the login throttle.
var (
	loginPageReserve       = ratelimit.Rate{Burst: 300, PerSecond: 50}
	loginPageReserveClient = ratelimit.Rate{Burst: 100, PerSecond: 1}
)

const (
	knownClientKeys = 16384
	knownClientTTL  = 30 * 24 * time.Hour
	// loginPageReserveKeys bounds the per-address reserve shares; only known
	// addresses are ever charged there.
	loginPageReserveKeys = 4096
)

// loginPageAssets are the static paths the dashboard serves from memory
// (serve*Asset and the page switch in ServeHTTP). Every path the login page
// loads, transitively, is one (TestLoginPageAssetsCoverTheWholePageWithoutDatabase),
// and every one is served without the database even with a forged session
// cookie (TestLoginPageClassNeverReachesTheDatabase).
var loginPageAssets = map[string]bool{
	"/": true, "/login": true, "/setup": true, "/app.js": true, "/app.css": true, "/favicon.ico": true,
	"/idle-ui.js": true, "/preview-ui.js": true, "/account-ui.js": true, "/desktop-ui.js": true,
	"/android-ui.js": true, "/file-stream-controller.js": true, "/file-stream-ui.js": true,
	"/vendor/xterm.js": true, "/vendor/addon-fit.js": true, "/vendor/xterm.css": true,
	"/terminal-controller.js": true, "/terminal-ui.js": true,
}

// loginPageAssetPrefix is served by serveDesktopAsset from the embedded noVNC
// tree; a missing or malformed path is answered 404 from memory.
const loginPageAssetPrefix = "/vendor/novnc/"

func loginPageAsset(path string) bool {
	return loginPageAssets[path] || strings.HasPrefix(path, loginPageAssetPrefix)
}

// loginPageRoute classifies an unrecognized request into the login page class.
func loginPageRoute(r *http.Request, cookieName string) bool {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	switch r.URL.Path {
	case "/v1/oidc/config":
		return true
	case "/v1/session":
		// Without a session cookie the dispatcher answers 401 before any
		// database work; with one it authenticates (not this class).
		return len(r.CookiesNamed(cookieName)) == 0
	}
	return loginPageAsset(r.URL.Path)
}

func knownClientKey(client string) [16]byte {
	sum := sha256.Sum256([]byte("known-login-client\x00" + client))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

// recognizeClient records that client completed a successful interactive
// login. The set holds address digests only, bounded by knownClientKeys.
func (l *requestLimiter) recognizeClient(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	k := knownClientKey(client)
	if _, ok := l.known[k]; !ok && len(l.known) >= knownClientKeys {
		var oldest [16]byte
		var oldestAt time.Time
		for key, until := range l.known {
			if !now.Before(until) {
				delete(l.known, key)
				continue
			}
			if oldestAt.IsZero() || until.Before(oldestAt) {
				oldest, oldestAt = key, until
			}
		}
		if len(l.known) >= knownClientKeys {
			delete(l.known, oldest)
		}
	}
	l.known[k] = now.Add(knownClientTTL)
}

func (l *requestLimiter) knownClientLocked(client string, now time.Time) bool {
	until, ok := l.known[knownClientKey(client)]
	return ok && now.Before(until)
}

func (l *requestLimiter) knownClient(client string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.knownClientLocked(client, l.now())
}

// admitLoginPageLocked charges the login page ceiling, then the known-address
// reserve. The caller already charged the client address.
func (l *requestLimiter) admitLoginPageLocked(client string, now time.Time) (bool, time.Duration) {
	ok, wait := l.loginPage.Take(l.limits.LoginPageGlobal, now)
	if ok || !l.knownClientLocked(client, now) {
		return ok, wait
	}
	if share, _ := l.pageReserveClients.Take(client, now); !share {
		return false, wait
	}
	if reserved, _ := l.pageReserve.Take(loginPageReserve, now); !reserved {
		return false, wait
	}
	l.pageReserved++
	return true, 0
}

// Handler glue: record and look up known client addresses.

func (h *Handler) recognizeClient(r *http.Request) {
	if h.limits != nil {
		h.limits.recognizeClient(requestClient(r))
	}
}

func (h *Handler) knownClient(r *http.Request) bool {
	return h.limits != nil && h.limits.knownClient(requestClient(r))
}
