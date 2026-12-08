package previewgateway

import (
	"crypto/sha256"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

// Request-rate limits (M7-03).
//
// Every request that passed the host and SNI checks is charged before the
// bootstrap ticket lookup, the preview session lookup, any pool slot and any
// relay work. Two classes share no bucket:
//
//   - Recognized: exactly one preview cookie whose digest is in the hint set,
//     i.e. the same session authenticated (bootstrap or AttachPreviewAdmitted) within
//     hintTTL on this process. Charged to its session, its user (across all of
//     the user's preview sessions), its client address, then the global
//     ceiling.
//   - Anonymous: everything else (bootstrap, no cookie, forged or unknown
//     cookie, a session not seen since restart). Charged to its client address
//     in a separate set, then to the anonymous global ceiling. When
//     AttachPreviewAdmitted authenticates such a request, its user is charged once and
//     the hint is learned.
//
// A distributed flood of forged cookies or bootstrap tickets can exhaust only
// the anonymous ceiling: recognized preview sessions keep service. Hints only
// classify; every request is still authenticated by AttachPreviewAdmitted, a failed
// authentication forgets the hint and an evicted hint only demotes a session.
// The client address is always the direct TCP peer: forwarding headers are
// never trusted on the preview listener (they are stripped before proxying).
//
// Bounded memory: every keyed set is a ratelimit.Keyed (a drained key is
// never refunded, overflow bucket when full); the hint set holds at most
// hintKeys digests. The existing stream pool (slots) still bounds concurrency.
const (
	limitClientKeys  = 16384
	limitSessionKeys = 16384
	limitUserKeys    = 16384
	hintKeys         = 16384
	hintTTL          = 10 * time.Minute
)

// Refusal scopes of the request limiter.
const (
	scopeClient  = "client"
	scopeSession = "session"
	scopeUser    = "user"
	scopeGlobal  = "global"
)

// rateLimitedError is a request-rate refusal raised after authentication (the
// user bucket of an anonymous admission).
type rateLimitedError struct {
	scope string
	wait  time.Duration
}

func (e rateLimitedError) Error() string { return "preview rate limited: " + e.scope }

type previewHint struct {
	user  string
	until time.Time
}

// admission records how a request was charged.
type admission struct {
	digest [32]byte
	cookie bool
	// user is the recognized user already charged, or "".
	user string
}

type limiter struct {
	mu                        sync.Mutex
	now                       func() time.Time
	limits                    config.PreviewLimits
	anonClients, clients      *ratelimit.Keyed
	sessions, users           *ratelimit.Keyed
	anonGlobal, global        ratelimit.Bucket
	hints                     map[[32]byte]previewHint
	hintSweep                 time.Time
	refusedAnon, refusedRecog uint64
}

func newLimiter(l config.PreviewLimits) (*limiter, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &limiter{
		now: time.Now, limits: l,
		anonClients: ratelimit.NewKeyed(l.Client, limitClientKeys),
		clients:     ratelimit.NewKeyed(l.Client, limitClientKeys),
		sessions:    ratelimit.NewKeyed(l.Session, limitSessionKeys),
		users:       ratelimit.NewKeyed(l.User, limitUserKeys),
		hints:       map[[32]byte]previewHint{},
	}, nil
}

func sessionDigest(token string) [32]byte {
	return sha256.Sum256([]byte("preview-session-hint\x00" + token))
}

// clientKey is the direct TCP peer: an IPv4 address, or the /64 of an IPv6
// address (the smallest prefix routinely assigned to one subscriber).
func clientKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "unparsed"
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// admit charges r. bootstrap requests are always anonymous: they carry a
// ticket, not a session.
func (l *limiter) admit(r *http.Request, bootstrap bool) (admission, string, time.Duration, bool) {
	var a admission
	if cookies := r.CookiesNamed(CookieName); !bootstrap && len(cookies) == 1 {
		a.cookie, a.digest = true, sessionDigest(cookies[0].Value)
	}
	client := clientKey(r.RemoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	hint, recognized := previewHint{}, false
	if a.cookie {
		if hint, recognized = l.hints[a.digest]; recognized && !now.Before(hint.until) {
			delete(l.hints, a.digest)
			recognized = false
		}
	}
	var ok bool
	var wait time.Duration
	scope := ""
	if recognized {
		a.user = hint.user
		if ok, wait = l.sessions.Take(string(a.digest[:]), now); !ok {
			scope = scopeSession
		} else if ok, wait = l.users.Take(hint.user, now); !ok {
			scope = scopeUser
		} else if ok, wait = l.clients.Take(client, now); !ok {
			scope = scopeClient
		} else if ok, wait = l.global.Take(l.limits.Global, now); !ok {
			scope = scopeGlobal
		}
		if !ok {
			l.refusedRecog++
		}
	} else {
		if ok, wait = l.anonClients.Take(client, now); !ok {
			scope = scopeClient
		} else if ok, wait = l.anonGlobal.Take(l.limits.AnonymousGlobal, now); !ok {
			scope = scopeGlobal
		}
		if !ok {
			l.refusedAnon++
		}
	}
	return a, scope, wait, ok
}

// admitPrincipal runs after AttachPreviewAdmitted authenticated token for user. An
// anonymous admission is charged to the user now; either way the hint is
// (re)learned so the session's next request is recognized.
func (l *limiter) admitPrincipal(a admission, token, user string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if a.user != user {
		if ok, wait := l.users.Take(user, now); !ok {
			return wait, false
		}
	}
	l.learnLocked(sessionDigest(token), user, now)
	return 0, true
}

// learn records a session the bootstrap just created for user.
func (l *limiter) learn(token, user string, until time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	d := sessionDigest(token)
	l.learnLocked(d, user, now)
	if h := l.hints[d]; until.Before(h.until) {
		h.until = until
		l.hints[d] = h
	}
}

func (l *limiter) learnLocked(d [32]byte, user string, now time.Time) {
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
	l.hints[d] = previewHint{user: user, until: now.Add(hintTTL)}
}

// forget drops the hint of a token that failed authentication.
func (l *limiter) forget(token string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hints, sessionDigest(token))
}

// rateLimited writes the typed refusal: 429
// {"error":"rate_limited","scope":...} with Retry-After in whole seconds.
func rateLimited(w http.ResponseWriter, scope string, wait time.Duration) {
	seconds := int(math.Ceil(wait.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, `{"error":"rate_limited","scope":%q}`+"\n", scope)
}

// Gateway glue. A Gateway built without New (unit-test literals) has no
// limiter and is not limited; New always installs one.

func (g *Gateway) admit(w http.ResponseWriter, r *http.Request, bootstrap bool) (admission, bool) {
	if g.limits == nil {
		return admission{}, true
	}
	a, scope, wait, ok := g.limits.admit(r, bootstrap)
	if !ok {
		rateLimited(w, scope, wait)
	}
	return a, ok
}

func (g *Gateway) admitPrincipal(a admission, token, user string) error {
	if g.limits == nil {
		return nil
	}
	if wait, ok := g.limits.admitPrincipal(a, token, user); !ok {
		return rateLimitedError{scopeUser, wait}
	}
	return nil
}

func (g *Gateway) forgetSession(token string) {
	if g.limits != nil {
		g.limits.forget(token)
	}
}

func (g *Gateway) learnSession(token, user string, until time.Time) {
	if g.limits != nil && user != "" {
		g.limits.learn(token, user, until)
	}
}
