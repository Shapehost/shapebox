package previewgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func smallPreviewLimits() config.PreviewLimits {
	return config.PreviewLimits{
		Client:          ratelimit.Rate{Burst: 3, PerSecond: 1},
		Session:         ratelimit.Rate{Burst: 4, PerSecond: 1},
		User:            ratelimit.Rate{Burst: 6, PerSecond: 1},
		AnonymousGlobal: ratelimit.Rate{Burst: 5, PerSecond: 1},
		Global:          ratelimit.Rate{Burst: 100, PerSecond: 50},
	}
}

// limitedGateway is testGateway with a limiter on a frozen clock. Attaching a
// session succeeds for cookies starting with "secret-cookie" (as user-a in
// project-a) and the request then stops at authorization (409), after every
// limit and the slot; other cookies are unauthorized.
func limitedGateway(t *testing.T, l config.PreviewLimits) (*Gateway, *fakeAuthority, string, *testClock) {
	t.Helper()
	g, f, host := testGateway(t)
	lim, err := newLimiter(l)
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{t: time.Now()}
	lim.now = clock.now
	g.limits = lim
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: "project-a"}, AttachmentID: "attachment"}, UserID: "user-a"}
	f.attachToken = func(token string) error {
		if strings.HasPrefix(token, "secret-cookie") {
			return nil
		}
		return machines.ErrUnauthorized
	}
	f.authorize = func() error { return machines.ErrConflict }
	return g, f, host, clock
}

func previewRequest(host, remote, cookie string) *http.Request {
	r := poolRequest(host)
	r.Header.Del("Cookie")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: cookie})
	}
	r.RemoteAddr = remote
	return r
}

func bootstrapRequest(host, remote, ticket string) *http.Request {
	r := httptest.NewRequest("POST", "https://"+host+BootstrapPath, strings.NewReader("token="+ticket))
	r.URL.Scheme, r.URL.Host, r.RequestURI = "", "", BootstrapPath
	r.Header.Set("Origin", "https://control.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remote
	return r
}

func serveGateway(g *Gateway, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func wantLimited(t *testing.T, w *httptest.ResponseRecorder, scope string) {
	t.Helper()
	var body struct{ Error, Scope string }
	retry, _ := strconv.Atoi(w.Header().Get("Retry-After"))
	if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "rate_limited" || body.Scope != scope || retry < 1 {
		t.Fatalf("want typed %s refusal, got %d %q Retry-After=%q", scope, w.Code, w.Body.String(), w.Header().Get("Retry-After"))
	}
}

func (f *fakeAuthority) counts() (attached, consumed, released int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attached, f.consumed, f.released
}

// Forged cookies, cookieless requests and bootstrap tickets are charged per
// client address and to the anonymous ceiling before any authority lookup:
// a refused request never reaches AttachPreview or ConsumePreviewTicket.
func TestGatewayRequestLimitsChargeBeforeAuthority(t *testing.T) {
	g, f, host, _ := limitedGateway(t, smallPreviewLimits())
	for i := 0; i < 3; i++ {
		if w := serveGateway(g, previewRequest(host, "198.18.0.1:1", "forged")); w.Code != 409 {
			t.Fatal("forged cookie within limits", w.Code)
		}
	}
	wantLimited(t, serveGateway(g, previewRequest(host, "198.18.0.1:2", "forged")), scopeClient)
	wantLimited(t, serveGateway(g, bootstrapRequest(host, "198.18.0.1:3", "secret-ticket")), scopeClient)
	wantLimited(t, serveGateway(g, previewRequest(host, "198.18.0.1:4", "")), scopeClient)
	if attached, consumed, _ := f.counts(); attached != 3 || consumed != 0 {
		t.Fatal("refused requests reached the authority", attached, consumed)
	}
	// Distributed: the anonymous ceiling (burst 5) refuses the rest.
	for i := 2; i < 4; i++ {
		if w := serveGateway(g, previewRequest(host, fmt.Sprintf("198.18.0.%d:1", i), "forged")); w.Code != 409 {
			t.Fatal("forged cookie within the anonymous ceiling", w.Code)
		}
	}
	wantLimited(t, serveGateway(g, previewRequest(host, "198.18.0.9:1", "forged")), scopeGlobal)
	wantLimited(t, serveGateway(g, bootstrapRequest(host, "198.18.0.10:1", "secret-ticket")), scopeGlobal)
	wantLimited(t, serveGateway(g, previewRequest(host, "2001:db8::1", "")), scopeGlobal)
	if attached, consumed, _ := f.counts(); attached != 5 || consumed != 0 {
		t.Fatal("refused requests reached the authority", attached, consumed)
	}
	if in, _, _ := g.slots.InUse(); in != 0 {
		t.Fatal("slots held", in)
	}
	// Invalid hosts are refused before any limit (no work, not charged).
	r := previewRequest(host, "198.18.0.1:1", "forged")
	r.Host = "elsewhere.test"
	if w := serveGateway(g, r); w.Code != 421 {
		t.Fatal(w.Code)
	}
}

// A session the bootstrap created is recognized on its first request and keeps
// service while forged requests exhaust the anonymous ceiling; it is bounded
// per session and per user.
func TestGatewayRecognizedSessionsSurviveAnonymousFlood(t *testing.T) {
	l := smallPreviewLimits()
	l.Client = ratelimit.Rate{Burst: 10, PerSecond: 1}
	g, f, host, _ := limitedGateway(t, l)
	if w := serveGateway(g, bootstrapRequest(host, "192.0.2.1:1", "secret-ticket-1")); w.Code != 200 {
		t.Fatal("bootstrap", w.Code)
	}
	for i := 0; ; i++ {
		w := serveGateway(g, previewRequest(host, fmt.Sprintf("198.18.1.%d:1", i), "forged"))
		if w.Code == 429 {
			wantLimited(t, w, scopeGlobal)
			break
		}
	}
	attached, _, _ := f.counts()
	for i := 0; i < 4; i++ {
		if w := serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-1")); w.Code != 409 {
			t.Fatal("recognized session refused during anonymous flood", i, w.Code, w.Body.String())
		}
	}
	if now, _, _ := f.counts(); now != attached+4 {
		t.Fatal("recognized requests did not reach attach", now-attached)
	}
	wantLimited(t, serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-1")), scopeSession)
	// A second session of the same user shares the user bucket (burst 6; 4
	// spent by the first session, the session refusal spent none).
	if w := serveGateway(g, bootstrapRequest(host, "192.0.2.2:1", "secret-ticket-2")); w.Code != 429 {
		t.Fatal("bootstrap is anonymous and the anonymous ceiling is exhausted", w.Code)
	}
	g.limits.learn("secret-cookie-2", "user-a", time.Unix(1_900_000_000, 0))
	for i := 0; i < 2; i++ {
		if w := serveGateway(g, previewRequest(host, "192.0.2.2:1", "secret-cookie-2")); w.Code != 409 {
			t.Fatal("second session", i, w.Code)
		}
	}
	wantLimited(t, serveGateway(g, previewRequest(host, "192.0.2.2:1", "secret-cookie-2")), scopeUser)
	if in, _, _ := g.slots.InUse(); in != 0 {
		t.Fatal("slots held", in)
	}
}

// An anonymous admission that authenticates is charged to its user once and
// learned; a drained user bucket refuses it typed before any attachment is
// created (SEC-10), without a slot; a failed authentication forgets the hint.
func TestGatewayAnonymousAdmissionChargesUserOnceAndLearns(t *testing.T) {
	l := smallPreviewLimits()
	l.AnonymousGlobal = ratelimit.Rate{Burst: 100, PerSecond: 1}
	l.Client = ratelimit.Rate{Burst: 100, PerSecond: 1}
	g, f, host, _ := limitedGateway(t, l)
	user := func() float64 { return g.limits.users.Tokens("user-a", g.limits.now()) }
	if w := serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-a")); w.Code != 409 || user() != 5 {
		t.Fatal("first request after restart", w.Code, user())
	}
	if _, ok := g.limits.hints[sessionDigest("secret-cookie-a")]; !ok {
		t.Fatal("authenticated session not learned")
	}
	if w := serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-a")); w.Code != 409 || user() != 4 {
		t.Fatal("recognized request charged the user twice", w.Code, user())
	}
	for i := 0; i < 4; i++ {
		serveGateway(g, previewRequest(host, "192.0.2.1:1", fmt.Sprint("secret-cookie-x", i)))
	}
	_, _, released := f.counts()
	created := f.created
	wantLimited(t, serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-b")), scopeUser)
	if _, _, now := f.counts(); now != released || f.created != created {
		t.Fatal("rate-limited request created an attachment", f.created-created, now-released)
	}
	if in, _, _ := g.slots.InUse(); in != 0 {
		t.Fatal("slots held", in)
	}
	// Authentication failure forgets the hint.
	f.attachToken = func(string) error { return machines.ErrUnauthorized }
	g.limits.learn("secret-cookie-c", "user-c", time.Unix(1_900_000_000, 0))
	serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-c"))
	if _, ok := g.limits.hints[sessionDigest("secret-cookie-c")]; ok {
		t.Fatal("unauthenticated session kept its hint")
	}
}

// Memory stays bounded under a key flood (frozen clock: nothing refills) and a
// session flood; after the sweep interval and a refill, fresh keys recover.
func TestGatewayLimiterBoundedUnderKeyAndSessionFlood(t *testing.T) {
	g, _, host, clock := limitedGateway(t, config.DefaultRequestLimits().Preview)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 40000; i++ {
		serveGateway(g, previewRequest(host, fmt.Sprintf("10.%d.%d.%d:1", i/65536, (i/256)%256, i%256), ""))
	}
	for i := 0; i < hintKeys+5000; i++ {
		g.limits.learn(fmt.Sprint("session-", i), fmt.Sprint("user-", i), time.Unix(1_900_000_000, 0))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	l := g.limits
	if l.anonClients.Len() > limitClientKeys || l.anonClients.Overflowed == 0 || len(l.hints) > hintKeys || l.sessions.Len() > limitSessionKeys || l.users.Len() > limitUserKeys {
		t.Fatal("limiter state unbounded", l.anonClients.Len(), l.anonClients.Overflowed, len(l.hints))
	}
	keys := l.anonClients.Len()
	clock.advance(ratelimit.SweepInterval + config.DefaultRequestLimits().Preview.Client.RefillTime() + config.DefaultRequestLimits().Preview.AnonymousGlobal.RefillTime())
	if w := serveGateway(g, previewRequest(host, "192.0.2.250:1", "")); w.Code != 401 {
		t.Fatal("fresh address not served after one sweep", w.Code)
	}
	t.Logf("40000 addresses + %d sessions: client keys %d (max %d), overflow charges %d, hints %d (max %d), heap %+.1f MiB after GC",
		hintKeys+5000, keys, limitClientKeys, l.anonClients.Overflowed, len(l.hints), hintKeys, float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20))
}

// New always installs a limiter and refuses limits that disable a bucket.
func TestNewRequiresValidPreviewLimits(t *testing.T) {
	ctx := context.Background()
	p, err := previeworigin.New("https://control.test", "https://preview.test")
	if err != nil {
		t.Fatal(err)
	}
	b := previewrelay.New(ctx)
	g, err := New(ctx, p, &machines.Store{}, b, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
	if err != nil || g.limits == nil || g.limits.limits != config.DefaultRequestLimits().Preview {
		t.Fatal("New must install the configured limiter", err)
	}
	bad := config.DefaultRequestLimits().Preview
	bad.Session = ratelimit.Rate{}
	if _, err = New(ctx, p, &machines.Store{}, b, streamlimit.DefaultShares(), bad); err == nil {
		t.Fatal("disabled session limit accepted")
	}
}

// Local flood harness (real clock, shipped defaults): a distributed set of
// forged cookies and bootstrap tickets floods the gateway while a recognized
// session keeps requesting. The recognized session is never refused and the
// anonymous requests reaching the authority stay within the anonymous budget.
func TestGatewayFloodFairness(t *testing.T) {
	limits := config.DefaultRequestLimits().Preview
	g, f, host := testGateway(t)
	lim, err := newLimiter(limits)
	if err != nil {
		t.Fatal(err)
	}
	g.limits = lim
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: "project-a"}, AttachmentID: "attachment"}, UserID: "user-a"}
	var anonAuthority atomic.Int64
	f.attachToken = func(token string) error {
		if token == "secret-cookie" {
			return nil
		}
		anonAuthority.Add(1)
		return machines.ErrUnauthorized
	}
	f.authorize = func() error { return machines.ErrConflict }
	if w := serveGateway(g, bootstrapRequest(host, "192.0.2.1:1", "secret-ticket")); w.Code != 200 {
		t.Fatal("bootstrap", w.Code)
	}
	_, consumedBefore, _ := f.counts()
	var sent, refused atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; ; i += 16 {
				select {
				case <-stop:
					return
				default:
				}
				remote := fmt.Sprintf("198.18.%d.%d:1", (i%5000)/250, (i%5000)%250)
				var r *http.Request
				if i%4 == 0 {
					r = bootstrapRequest(host, remote, "forged-ticket")
				} else {
					r = previewRequest(host, remote, fmt.Sprint("forged-", i%64))
				}
				sent.Add(1)
				if serveGateway(g, r).Code == 429 {
					refused.Add(1)
				}
			}
		}(w)
	}
	legit := 0
	for time.Since(start) < 2*time.Second {
		if w := serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie")); w.Code != 409 {
			t.Errorf("recognized session refused during flood: %d %s", w.Code, w.Body.String())
		}
		legit++
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	_, consumed, _ := f.counts()
	reached := anonAuthority.Load() + int64(consumed-consumedBefore)
	budget := limits.AnonymousGlobal.Burst + limits.AnonymousGlobal.PerSecond*elapsed
	if float64(reached) > budget {
		t.Errorf("anonymous requests reached the authority %d times > budget %.0f", reached, budget)
	}
	t.Logf("flood %.1fs: %d anonymous requests (%.0f/s), %d refused 429, %d reached the authority (budget %.0f); recognized session %d requests, all served",
		elapsed, sent.Load(), float64(sent.Load())/elapsed, refused.Load(), reached, budget, legit)
}
