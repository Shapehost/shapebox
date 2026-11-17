package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Credential-bearing anonymous routes (login, bootstrap, password change, OIDC
// start, node redeem) are throttled per client address, per account identifier
// and by a global ceiling. A single client address or a single targeted account
// can no longer starve every other login, as the former process-wide bucket
// allowed.
//
// Enumeration: the account bucket is keyed by the normalized identifier that
// was submitted, charged before any database lookup and refused with the same
// 429 body whether or not the account exists. auth.Login already spends one
// Argon2 derivation for unknown accounts.
//
// Bounded memory: each keyed map holds at most throttleKeys entries. When full,
// buckets that have refilled completely are dropped first (forgetting such a
// bucket is indistinguishable from keeping it); otherwise the least recently
// charged bucket is dropped. Account buckets are created only after the client
// and global buckets admitted the request, so evicting a drained account bucket
// needs throttleKeys newer accounts, which takes at least
// throttleKeys/globalRate seconds; loginAccount refills completely in less time
// than that, so eviction never grants an account extra attempts
// (TestLoginThrottleEvictionNeverRefillsEarly).
const throttleKeys = 4096

type bucketParams struct{ burst, rate float64 }

var (
	loginClient  = bucketParams{burst: 10, rate: 1}
	loginAccount = bucketParams{burst: 6, rate: 0.1}
	loginGlobal  = bucketParams{burst: 60, rate: 10}
	redeemClient = bucketParams{burst: 10, rate: 1}
	redeemGlobal = bucketParams{burst: 20, rate: 2}
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) refill(p bucketParams, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * p.rate
	}
	if b.tokens > p.burst {
		b.tokens = p.burst
	}
	b.last = now
}
func (b *tokenBucket) take(p bucketParams, now time.Time) bool {
	b.refill(p, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type keyedBuckets struct {
	params bucketParams
	max    int
	m      map[string]*tokenBucket
}

func newKeyedBuckets(p bucketParams, max int) *keyedBuckets {
	return &keyedBuckets{params: p, max: max, m: make(map[string]*tokenBucket)}
}
func (k *keyedBuckets) take(key string, now time.Time) bool {
	b := k.m[key]
	if b == nil {
		if len(k.m) >= k.max {
			k.evict(now)
		}
		b = &tokenBucket{tokens: k.params.burst, last: now}
		k.m[key] = b
	}
	return b.take(k.params, now)
}
func (k *keyedBuckets) evict(now time.Time) {
	var oldest string
	var oldestAt time.Time
	for key, b := range k.m {
		if b.tokens+now.Sub(b.last).Seconds()*k.params.rate >= k.params.burst {
			delete(k.m, key)
			continue
		}
		if oldest == "" || b.last.Before(oldestAt) {
			oldest, oldestAt = key, b.last
		}
	}
	if len(k.m) >= k.max && oldest != "" {
		delete(k.m, oldest)
	}
}

type throttle struct {
	mu       sync.Mutex
	now      func() time.Time
	global   tokenBucket
	globalP  bucketParams
	clients  *keyedBuckets
	accounts *keyedBuckets
}

func newThrottle(client, global bucketParams, account *bucketParams) *throttle {
	t := &throttle{now: time.Now, globalP: global, clients: newKeyedBuckets(client, throttleKeys)}
	t.global = tokenBucket{tokens: global.burst, last: t.now()}
	if account != nil {
		t.accounts = newKeyedBuckets(*account, throttleKeys)
	}
	return t
}
func newLoginThrottle() *throttle {
	a := loginAccount
	return newThrottle(loginClient, loginGlobal, &a)
}
func newRedeemThrottle() *throttle { return newThrottle(redeemClient, redeemGlobal, nil) }

// admitClient charges the client address first, so a refused address never
// spends the shared global ceiling.
func (t *throttle) admitClient(r *http.Request) bool {
	key := clientKey(r.RemoteAddr)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	return t.clients.take(key, now) && t.global.take(t.globalP, now)
}
func (t *throttle) admitAccount(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.accounts.take(key, t.now())
}

// clientKey groups IPv6 clients by /64, the smallest prefix routinely assigned
// to one subscriber; IPv4 and IPv4-mapped clients are keyed by address.
func clientKey(remote string) string {
	host, _, e := net.SplitHostPort(remote)
	if e != nil {
		host = remote
	}
	a, e := netip.ParseAddr(host)
	if e != nil {
		return "unparsed"
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// emailThrottleKey applies the authentication service's normalization (trim,
// lower case) so case and whitespace variants share one bucket. The key is a
// digest: the map never retains submitted identifiers.
func emailThrottleKey(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return "email:" + hex.EncodeToString(sum[:16])
}

func throttled(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	failure(w, 429, "try_later")
}
