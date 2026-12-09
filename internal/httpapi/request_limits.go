package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// General request rate limiting (M7-03).
//
// Every browser request except GET /healthz and GET /readyz is charged before
// any database work. Two classes share no bucket:
//
//   - Recognized: the request carries exactly one session cookie whose digest
//     is in the session hint set, i.e. the same token authenticated
//     successfully within hintTTL. It is charged to its user (across all
//     sessions and addresses), then to its client address in the
//     authenticated client set, then to the authenticated global ceiling.
//   - Anonymous: everything else (no cookie, unknown or forged cookie, a
//     session not seen since restart). It is charged to its client address in
//     the anonymous client set, then to the anonymous global ceiling (except
//     the credential routes, see credentialRoute). After
//     the route authenticates the session (one query it performs anyway), the
//     user bucket is charged and the hint is learned, so the next request is
//     recognized without any additional database access.
//     Unrecognized requests for the login page, its static assets and the
//     two database-free login probes are charged to the client address and
//     then to login_page_global instead (login_page_limits.go).
//
// A distributed anonymous flood can exhaust only the anonymous ceiling:
// recognized users keep service. Hints only classify; every request is still
// authenticated by the database, a failed authentication forgets the hint, and
// an evicted hint only demotes a session to the anonymous class.
//
// Node mTLS routes with a CA-verified client certificate skip the browser
// buckets and are charged per node identity instead (admitNode); the redeem
// routes keep their own redeem throttle. Node relay pools additionally cap one
// node's share of every control and data pool (acquireNodeRelay).
//
// Bounded memory: every keyed set is a ratelimit.Keyed (never refunds a
// drained key, overflow bucket when full); the hint set holds at most
// hintKeys digests.
const (
	limitClientKeys = 16384
	limitUserKeys   = 16384
	limitNodeKeys   = 4096
	hintKeys        = 16384
	hintTTL         = 10 * time.Minute
)

// scopeNode is the typed refusal scope for a node's share of a relay pool or
// its request bucket.
const scopeNode streamlimit.Scope = "node"

type sessionHint struct {
	user  string
	until time.Time
}

type requestLimiter struct {
	mu                        sync.Mutex
	now                       func() time.Time
	limits                    config.RequestLimits
	anonClients, authClients  *ratelimit.Keyed
	users, nodes              *ratelimit.Keyed
	anonGlobal, authGlobal    ratelimit.Bucket
	hints                     map[[32]byte]sessionHint
	hintSweep                 time.Time
	relayHeld                 map[relayKey]int
	refusedAnon, refusedRecog uint64
	// Login page class and known-address reserve (login_page_limits.go).
	loginPage, pageReserve ratelimit.Bucket
	pageReserveClients     *ratelimit.Keyed
	known                  map[[16]byte]time.Time
	pageReserved           uint64
}

type relayKey struct {
	pool string
	node string
}

func newRequestLimiter(l config.RequestLimits) *requestLimiter {
	if l.Validate() != nil {
		panic("httpapi: invalid request limits")
	}
	return &requestLimiter{
		now: time.Now, limits: l,
		anonClients: ratelimit.NewKeyed(l.Client, limitClientKeys),
		authClients: ratelimit.NewKeyed(l.AuthenticatedClient, limitClientKeys),
		users:       ratelimit.NewKeyed(l.User, limitUserKeys),
		nodes:       ratelimit.NewKeyed(l.Node, limitNodeKeys),
		hints:       map[[32]byte]sessionHint{},
		relayHeld:   map[relayKey]int{},

		pageReserveClients: ratelimit.NewKeyed(loginPageReserveClient, loginPageReserveKeys),
		known:              map[[16]byte]time.Time{},
	}
}

// testRequestLimits, when set by a test build, replaces the configured limits
// of every Handler built by New. It is nil in production builds.
var testRequestLimits *config.RequestLimits

// admission records how ServeHTTP charged a browser request.
type admission struct {
	client string
	digest [32]byte
	cookie bool
	// user is the recognized user already charged, or "".
	user string
}

type admissionContext struct{}

func requestAdmission(r *http.Request) *admission {
	a, _ := r.Context().Value(admissionContext{}).(*admission)
	return a
}

func sessionDigest(token string) [32]byte {
	return sha256.Sum256([]byte("session-hint\x00" + token))
}

// limitExempt reports routes that are never charged: health and readiness
// (readiness probes the database at most once per cache interval).
func limitExempt(r *http.Request) bool {
	return r.Method == http.MethodGet && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz")
}

// credentialRoute reports the anonymous credential routes. Their global
// ceiling is the login throttle's (with its recognized-client reserve for
// password login), not the anonymous global ceiling: otherwise any distributed
// anonymous flood would also refuse every login, including a returning user's.
// The OIDC callback belongs here too: it completes an OIDC login and is
// charged to the login throttle before its flow lookup. They are still charged
// to the anonymous client bucket.
func credentialRoute(r *http.Request) bool {
	switch {
	case r.Method == http.MethodPost:
		return r.URL.Path == "/v1/login" || r.URL.Path == "/v1/bootstrap" || r.URL.Path == "/v1/oidc/start"
	case r.Method == http.MethodGet:
		return r.URL.Path == "/v1/oidc/callback"
	}
	return false
}

func isRedeemRoute(path string) bool {
	return path == "/v1/node-enrollments/redeem" || path == "/v1/node-certificate-recoveries/redeem"
}

func isNodeSocketRoute(path string) bool {
	switch path {
	case "/v1/nodes/terminal-relay", "/v1/nodes/desktop-relay", "/v1/nodes/desktop-data", "/v1/nodes/file-stream-relay", "/v1/nodes/file-stream-data", "/v1/nodes/preview-relay", "/v1/nodes/preview-data":
		return true
	}
	return false
}

// nodeLimited reports node mTLS routes presented with a CA-verified client
// certificate; they are charged per node by the route handler. The same paths
// without a verified chain are charged as anonymous browser requests (they are
// refused before any database work).
func nodeLimited(r *http.Request) bool {
	if !(isNodeSocketRoute(r.URL.Path) || (isMachineRoute(r.URL.Path) && !isRedeemRoute(r.URL.Path))) {
		return false
	}
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0
}

// admitBrowser charges r and returns the request carrying its admission.
func (l *requestLimiter) admitBrowser(r *http.Request, cookieName string) (*http.Request, string, time.Duration, bool) {
	a := &admission{client: requestClient(r)}
	if cookies := r.CookiesNamed(cookieName); len(cookies) == 1 {
		a.cookie, a.digest = true, sessionDigest(cookies[0].Value)
	}
	l.mu.Lock()
	now := l.now()
	hint, recognized := sessionHint{}, false
	if a.cookie {
		hint, recognized = l.hints[a.digest]
		if recognized && !now.Before(hint.until) {
			delete(l.hints, a.digest)
			recognized = false
		}
	}
	var ok bool
	var wait time.Duration
	scope := ""
	if recognized {
		a.user = hint.user
		switch ok, wait = l.users.Take(hint.user, now); {
		case !ok:
			scope = "user"
		default:
			if ok, wait = l.authClients.Take(a.client, now); !ok {
				scope = "client"
			} else if ok, wait = l.authGlobal.Take(l.limits.AuthenticatedGlobal, now); !ok {
				scope = "global"
			}
		}
		if !ok {
			l.refusedRecog++
		}
	} else {
		if ok, wait = l.anonClients.Take(a.client, now); !ok {
			scope = "client"
		} else if loginPageRoute(r, cookieName) {
			if ok, wait = l.admitLoginPageLocked(a.client, now); !ok {
				scope = "global"
			}
		} else if !credentialRoute(r) {
			if ok, wait = l.anonGlobal.Take(l.limits.AnonymousGlobal, now); !ok {
				scope = "global"
			}
		}
		if !ok {
			l.refusedAnon++
		}
	}
	l.mu.Unlock()
	return r.WithContext(context.WithValue(r.Context(), admissionContext{}, a)), scope, wait, ok
}

// admitPrincipal runs after a route authenticated token as user. An anonymous
// admission is charged to the user now; either way the hint is (re)learned.
func (l *requestLimiter) admitPrincipal(r *http.Request, token, user string) (time.Duration, bool) {
	a := requestAdmission(r)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if a == nil || a.user != user {
		if ok, wait := l.users.Take(user, now); !ok {
			return wait, false
		}
	}
	l.learnLocked(sessionDigest(token), user, now)
	return 0, true
}

func (l *requestLimiter) learn(token, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.learnLocked(sessionDigest(token), user, l.now())
}

func (l *requestLimiter) learnLocked(d [32]byte, user string, now time.Time) {
	if _, ok := l.hints[d]; !ok && len(l.hints) >= hintKeys {
		if l.hintSweep.IsZero() || now.Sub(l.hintSweep) < 0 || now.Sub(l.hintSweep) >= ratelimit.SweepInterval {
			l.hintSweep = now
			for k, h := range l.hints {
				if !now.Before(h.until) {
					delete(l.hints, k)
				}
			}
		}
		// Still full: demote one arbitrary session to the anonymous class.
		// Eviction never refunds a bucket; it only changes classification.
		for k := range l.hints {
			if len(l.hints) < hintKeys {
				break
			}
			delete(l.hints, k)
		}
	}
	l.hints[d] = sessionHint{user: user, until: now.Add(hintTTL)}
}

// forget drops the hint of a token that failed authentication or ended.
func (l *requestLimiter) forget(token string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hints, sessionDigest(token))
}

// forgetUser drops every hint of user, after this process revoked all of the
// user's sessions (password change). Without it a revoked session (for example
// a stolen cookie the user just locked out) would stay recognized for up to
// hintTTL and could keep draining the user's bucket on routes that never
// authenticate (assets, pages), refusing the user's new session.
func (l *requestLimiter) forgetUser(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for d, h := range l.hints {
		if h.user == user {
			delete(l.hints, d)
		}
	}
}

// nodeIdentity is the CA-issued SPIFFE node identity of a verified leaf, or
// a certificate digest if the leaf carries none (refused later by the store).
func nodeIdentity(leaf *x509.Certificate) string {
	const prefix = "spiffe://agents-cloud/nodes/"
	if len(leaf.URIs) == 1 {
		if u := leaf.URIs[0].String(); strings.HasPrefix(u, prefix) && len(u) > len(prefix) {
			return "node:" + u[len(prefix):]
		}
	}
	sum := sha256.Sum256(leaf.Raw)
	return "cert:" + hex.EncodeToString(sum[:16])
}

func (l *requestLimiter) admitNodeKey(node string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ok, wait := l.nodes.Take(node, l.now())
	return wait, ok
}

// acquireNodeRelay takes one slot of a node relay pool, refusing a node that
// already holds its share (cap(slots) * node_relay_percent, at least one).
// The release function is idempotent.
func (l *requestLimiter) acquireNodeRelay(pool string, slots chan struct{}, node string) (func(), streamlimit.Scope, bool) {
	key := relayKey{pool, node}
	l.mu.Lock()
	limit := cap(slots) * l.limits.NodeRelayPercent / 100
	if limit < 1 {
		limit = 1
	}
	if l.relayHeld[key] >= limit {
		l.mu.Unlock()
		return nil, scopeNode, false
	}
	l.relayHeld[key]++
	l.mu.Unlock()
	drop := func() {
		l.mu.Lock()
		if l.relayHeld[key]--; l.relayHeld[key] <= 0 {
			delete(l.relayHeld, key)
		}
		l.mu.Unlock()
	}
	select {
	case slots <- struct{}{}:
	default:
		drop()
		return nil, streamlimit.ScopeGlobal, false
	}
	var once sync.Once
	return func() { once.Do(func() { <-slots; drop() }) }, "", true
}

// relayHolders reports held relay slots per pool and node (tests).
func (l *requestLimiter) relayHolders() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.relayHeld)
}

func retryAfter(w http.ResponseWriter, wait time.Duration) {
	seconds := int(math.Ceil(wait.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

// rateLimited is the typed refusal of the general request limiter.
func rateLimited(w http.ResponseWriter, scope string, wait time.Duration) {
	retryAfter(w, wait)
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited", "scope": scope})
}

// Handler glue. A Handler built without New (unit-test literals) has no
// limiter and is not limited; New always installs one.

func (h *Handler) admitPrincipal(w http.ResponseWriter, r *http.Request, token, user string) bool {
	if h.limits == nil {
		return true
	}
	if wait, ok := h.limits.admitPrincipal(r, token, user); !ok {
		rateLimited(w, "user", wait)
		return false
	}
	return true
}

func (h *Handler) forgetSession(token string) {
	if h.limits != nil {
		h.limits.forget(token)
	}
}

func (h *Handler) forgetUserSessions(user string) {
	if h.limits != nil {
		h.limits.forgetUser(user)
	}
}

func (h *Handler) learnSession(token, user string) {
	if h.limits != nil {
		h.limits.learn(token, user)
	}
}

// admitNode charges a node route presented with a verified leaf certificate.
func (h *Handler) admitNode(w http.ResponseWriter, leaf *x509.Certificate) bool {
	if h.limits == nil {
		return true
	}
	if wait, ok := h.limits.admitNodeKey(nodeIdentity(leaf)); !ok {
		rateLimited(w, string(scopeNode), wait)
		return false
	}
	return true
}

// acquireRelay takes a node relay slot with the node's share enforced and
// writes the typed refusal on failure.
func (h *Handler) acquireRelay(w http.ResponseWriter, pool, code string, slots chan struct{}, leaf *x509.Certificate) (func(), bool) {
	if h.limits == nil {
		select {
		case slots <- struct{}{}:
			return func() { <-slots }, true
		default:
			poolRefused(w, code, streamlimit.ScopeGlobal)
			return nil, false
		}
	}
	release, scope, ok := h.limits.acquireNodeRelay(pool, slots, nodeIdentity(leaf))
	if !ok {
		poolRefused(w, code, scope)
		return nil, false
	}
	return release, true
}
