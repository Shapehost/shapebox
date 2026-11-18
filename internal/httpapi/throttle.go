package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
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
	// loginReserve admits login attempts the exhausted global ceiling refused,
	// but only for an account and client address pair that completed a
	// successful login within recognizedTTL (see admitLoginAccount).
	loginReserve = bucketParams{burst: 10, rate: 1}
	// oidcReserve admits OIDC starts the exhausted global ceiling refused,
	// but only from a known client address, and at most oidcReserveClient per
	// address (see admitOIDCStart).
	oidcReserve       = bucketParams{burst: 10, rate: 1}
	oidcReserveClient = bucketParams{burst: 3, rate: 0.05}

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
	// reserve and recognized implement the recognized-client login reserve.
	reserve    tokenBucket
	recognized map[[16]byte]time.Time
	// oidcReserve, oidcClients and oidcPending implement the OIDC reserve.
	oidcReserve tokenBucket
	oidcClients *keyedBuckets
	oidcPending map[[16]byte]time.Time
}

// Recognized-client reserve: a distributed client set can exhaust the global
// login ceiling (it protects Argon2 and database capacity). An attempt refused
// only by that ceiling is still admitted through a small separate reserve when
// its account identifier and client address previously completed a successful
// login, so a returning user on a known address keeps signing in during such a
// flood. An attacker needs both the victim's identifier and the victim's
// address (IPv4 address or IPv6 /64) to draw on the reserve, and every reserve
// attempt is still charged to the account bucket. Unknown accounts are never
// recognized and receive the ordinary 429. The set holds pair digests only,
// bounded by recognizedKeys; it is written only after a successful login.
const (
	recognizedKeys = 16384
	recognizedTTL  = 30 * 24 * time.Hour
)

func newThrottle(client, global bucketParams, account *bucketParams) *throttle {
	t := &throttle{now: time.Now, globalP: global, clients: newKeyedBuckets(client, throttleKeys)}
	t.global = tokenBucket{tokens: global.burst, last: t.now()}
	if account != nil {
		t.accounts = newKeyedBuckets(*account, throttleKeys)
		t.reserve = tokenBucket{tokens: loginReserve.burst, last: t.global.last}
		t.recognized = map[[16]byte]time.Time{}
		t.oidcReserve = tokenBucket{tokens: oidcReserve.burst, last: t.global.last}
		t.oidcClients = newKeyedBuckets(oidcReserveClient, throttleKeys)
		t.oidcPending = map[[16]byte]time.Time{}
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
	key := requestClient(r)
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

// admitLoginClient is admitClient for login and bootstrap. When the client
// bucket admitted the attempt but the global ceiling refused it, deferred is
// true: admitLoginAccount may still admit it from the recognized reserve once
// the submitted account is known. The body is decoded in between, which costs
// no database or Argon2 work.
func (t *throttle) admitLoginClient(r *http.Request) (ok, deferred bool) {
	key := requestClient(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if !t.clients.take(key, now) {
		return false, false
	}
	if t.global.take(t.globalP, now) {
		return true, false
	}
	return false, true
}

func recognizedKey(account, client string) [16]byte {
	sum := sha256.Sum256([]byte("recognized-login\x00" + account + "\x00" + client))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

// admitLoginAccount charges the account bucket; a deferred attempt must first
// be a recognized pair and take a reserve token.
func (t *throttle) admitLoginAccount(account string, r *http.Request, deferred bool) bool {
	client := requestClient(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if deferred {
		until, known := t.recognized[recognizedKey(account, client)]
		if !known || !now.Before(until) || !t.reserve.take(loginReserve, now) {
			return false
		}
	}
	return t.accounts.take(account, now)
}

// recognize records a successful login of account from r's client address.
func (t *throttle) recognize(account string, r *http.Request) {
	k := recognizedKey(account, requestClient(r))
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if _, ok := t.recognized[k]; !ok && len(t.recognized) >= recognizedKeys {
		var oldest [16]byte
		var oldestAt time.Time
		for key, until := range t.recognized {
			if !now.Before(until) {
				delete(t.recognized, key)
				continue
			}
			if oldestAt.IsZero() || until.Before(oldestAt) {
				oldest, oldestAt = key, until
			}
		}
		if len(t.recognized) >= recognizedKeys {
			delete(t.recognized, oldest)
		}
	}
	t.recognized[k] = now.Add(recognizedTTL)
}

// clientKey groups IPv6 clients by /64, the smallest prefix routinely assigned
// to one subscriber; IPv4 and IPv4-mapped clients are keyed by address.
func clientKey(remote string) string {
	a, ok := peerAddr(remote)
	if !ok {
		return "unparsed"
	}
	return addrKey(a)
}

func addrKey(a netip.Addr) string {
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

// OIDC reserve. An OIDC start carries no account identifier, so the
// recognized pair of password login cannot apply. Instead:
//
//   - POST /v1/oidc/start refused only by the exhausted global ceiling is
//     admitted from oidcReserve when the client address completed a
//     successful interactive login (password, bootstrap or OIDC) within
//     knownClientTTL, charged first to a per-address share (oidcReserveClient)
//     so one known address cannot drain the reserve.
//   - GET /v1/oidc/callback refused only by the global ceiling is admitted
//     when its browser-binding cookie belongs to a flow this process started
//     within oidcPendingTTL. Each started flow admits at most one callback
//     this way, so callbacks never exceed admitted starts.
//
// Enumeration: the decision depends only on the requester's own client
// address and on a flow secret it was issued, never on an account, subject or
// e-mail address, so it reveals nothing about accounts. What it can reveal,
// only while the global ceiling is exhausted, is whether the requester's own
// address (IPv4 address or IPv6 /64, possibly shared behind NAT) had a
// successful login within 30 days.
const (
	oidcPendingKeys = 4096
	oidcPendingTTL  = 5 * time.Minute
)

func oidcPendingKey(browser string) [16]byte {
	sum := sha256.Sum256([]byte("oidc-pending\x00" + browser))
	var k [16]byte
	copy(k[:], sum[:16])
	return k
}

// admitOIDCStart is admitClient for OIDC start with the known-address reserve.
func (t *throttle) admitOIDCStart(r *http.Request, known bool) bool {
	key := requestClient(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if !t.clients.take(key, now) {
		return false
	}
	if t.global.take(t.globalP, now) {
		return true
	}
	return known && t.oidcClients.take(key, now) && t.oidcReserve.take(oidcReserve, now)
}

// startedOIDC records a flow started by this process. With the default rates
// the set cannot fill within oidcPendingTTL; if it does, the flow's callback
// is charged to the global ceiling only.
func (t *throttle) startedOIDC(browser string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if len(t.oidcPending) >= oidcPendingKeys {
		for k, until := range t.oidcPending {
			if !now.Before(until) {
				delete(t.oidcPending, k)
			}
		}
		if len(t.oidcPending) >= oidcPendingKeys {
			return
		}
	}
	t.oidcPending[oidcPendingKey(browser)] = now.Add(oidcPendingTTL)
}

// admitOIDCCallback is admitClient for the OIDC callback; a callback of a flow
// this process started is admitted once even when the global ceiling is
// exhausted.
func (t *throttle) admitOIDCCallback(r *http.Request, browser string) bool {
	key := requestClient(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if !t.clients.take(key, now) {
		return false
	}
	k := oidcPendingKey(browser)
	until, pending := t.oidcPending[k]
	delete(t.oidcPending, k)
	return t.global.take(t.globalP, now) || (pending && now.Before(until))
}
