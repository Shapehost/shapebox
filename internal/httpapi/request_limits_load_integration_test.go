//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/ratelimit"
)

// Local load/abuse harness for M7-03 request limits. It drives the real
// handler and PostgreSQL with the shipped default limits (real clock):
//
//   - API and stream flood: a distributed anonymous set (5,000 addresses,
//     forged well-formed session tokens) and one authenticated attacker
//     rotating 500 addresses, while the legitimate user keeps polling the API
//     and reopening the operation-event stream through a real HTTP server.
//   - Key flood: 40,000 distinct addresses, one request each.
//   - Login flood: a distributed set exhausts the global login ceiling while a
//     returning user signs in from a known address.
//
// Assertions are fairness (the legitimate principal keeps service), attacker
// admissions within their bucket budgets, and bounded limiter memory. The
// logged rates are single-process local measurements (in-process requests,
// container PostgreSQL, -race when run so), not capacity claims.
func TestRequestLimitsLoadFairnessAndBoundedMemory(t *testing.T) {
	f := newEventFixture(t)
	limits := config.DefaultRequestLimits()
	f.handler.limits = newRequestLimiter(limits)
	mallory := f.addEventsUser(t, "mallory", "viewer")
	origin := f.server.URL

	legit := func(path string) (int, time.Duration) {
		start := time.Now()
		r, _ := http.NewRequestWithContext(f.ctx, "GET", origin+path, nil)
		r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Error(e)
			return 0, 0
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return response.StatusCode, time.Since(start)
	}
	legitStream := func() int {
		response, cancel := f.openAs(t, f.token)
		defer cancel()
		defer response.Body.Close()
		if response.StatusCode == 200 {
			readEvent(t, bufio.NewReader(response.Body))
		}
		return response.StatusCode
	}
	inProcess := func(method, path, remote, cookie string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, bytes.NewReader(body))
		r.RemoteAddr = remote
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: cookie})
		}
		if method == "POST" {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		return w
	}
	// The legitimate session was active before the attack (it is recognized).
	if code, _ := legit("/v1/session"); code != 200 {
		t.Fatal("warm-up", code)
	}

	// Phase 1: API and stream flood.
	forged := make([]string, 64)
	for i := range forged {
		forged[i], _ = auth.GenerateToken()
	}
	paths := []string{"/v1/projects", "/v1/session", "/v1/projects/" + f.project + "/operations/" + f.operation + "/events"}
	var anonSent, anonPassed, malSent, malAdmitted, malUser atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	start := time.Now()
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; ; i += 16 {
				select {
				case <-stop:
					return
				default:
				}
				w := inProcess("GET", paths[i%len(paths)], fmt.Sprintf("198.18.%d.%d:1", (i%5000)/250, (i%5000)%250), forged[i%len(forged)], nil)
				anonSent.Add(1)
				if w.Code != 429 {
					anonPassed.Add(1)
				}
			}
		}(g)
	}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; ; i += 8 {
				select {
				case <-stop:
					return
				default:
				}
				w := inProcess("GET", "/v1/projects", fmt.Sprintf("203.0.113.%d:1", i%250), mallory, nil)
				malSent.Add(1)
				switch {
				case w.Code == 200:
					malAdmitted.Add(1)
				case w.Code == 429 && bytes.Contains(w.Body.Bytes(), []byte(`"scope":"user"`)):
					malUser.Add(1)
				}
			}
		}(g)
	}
	var latencies []time.Duration
	legitAPI, legitStreams := 0, 0
	for time.Since(start) < 3*time.Second {
		code, latency := legit("/v1/projects")
		if code != 200 {
			t.Errorf("legitimate API request refused during flood: %d", code)
		}
		legitAPI++
		latencies = append(latencies, latency)
		if legitAPI%10 == 0 {
			if code := legitStream(); code != 200 {
				t.Errorf("legitimate stream refused during flood: %d", code)
			}
			legitStreams++
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	anonBudget := limits.AnonymousGlobal.Burst + limits.AnonymousGlobal.PerSecond*elapsed
	if float64(anonPassed.Load()) > anonBudget {
		t.Errorf("anonymous flood passed %d > global budget %.0f", anonPassed.Load(), anonBudget)
	}
	// +1: mallory's very first request is anonymous until its session is learned.
	userBudget := limits.User.Burst + limits.User.PerSecond*elapsed + 1
	if float64(malAdmitted.Load()) > userBudget || malUser.Load() == 0 {
		t.Errorf("authenticated attacker admitted %d > user budget %.0f (user refusals %d)", malAdmitted.Load(), userBudget, malUser.Load())
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	t.Logf("phase 1 (%.1fs): anonymous %d sent (%.0f/s), %d passed limits (budget %.0f); attacker user %d sent, %d admitted (budget %.0f), %d refused scope=user; legitimate %d API (p50 %s, max %s) + %d streams, all served",
		elapsed, anonSent.Load(), float64(anonSent.Load())/elapsed, anonPassed.Load(), anonBudget, malSent.Load(), malAdmitted.Load(), userBudget, malUser.Load(),
		legitAPI, latencies[len(latencies)/2].Round(time.Microsecond), latencies[len(latencies)-1].Round(time.Microsecond), legitStreams)

	// Phase 2: key flood. The limiter clock is frozen so no flooded bucket
	// refills (the worst case for memory, independent of machine speed).
	// Memory stays bounded and the legitimate user is served.
	l := f.handler.limits
	frozen := &fakeClock{t: time.Now()}
	l.mu.Lock()
	l.now = frozen.now
	l.mu.Unlock()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	keyStart := time.Now()
	const keys = 40000
	for i := 0; i < keys; i++ {
		inProcess("GET", "/app.js", fmt.Sprintf("198.%d.%d.%d:1", 18+i/65536, (i/256)%256, i%256), "", nil)
	}
	keyElapsed := time.Since(keyStart)
	runtime.GC()
	runtime.ReadMemStats(&after)
	l.mu.Lock()
	clients, overflowed, hints, users := l.anonClients.Len(), l.anonClients.Overflowed, len(l.hints), l.users.Len()
	l.mu.Unlock()
	if clients > limitClientKeys || overflowed == 0 || hints > hintKeys || users > limitUserKeys {
		t.Errorf("limiter state unbounded: clients %d overflow %d hints %d users %d", clients, overflowed, hints, users)
	}
	if code, _ := legit("/v1/projects"); code != 200 {
		t.Errorf("legitimate user refused after key flood: %d", code)
	}
	// Residual by design: until the next sweep a fresh address shares the
	// overflow bucket the flood drained. Once the flood's buckets are full
	// again (1/rate) and a sweep may run, fresh addresses get their own bucket.
	fresh := inProcess("GET", "/app.js", "192.0.2.77:1", "", nil).Code
	if fresh != 429 {
		t.Errorf("fresh address during a saturating key flood: %d, want the drained overflow bucket's 429", fresh)
	}
	l.mu.Lock()
	l.now = time.Now
	l.mu.Unlock()
	time.Sleep(ratelimit.SweepInterval + limits.Client.RefillTime())
	if code := inProcess("GET", "/app.js", "192.0.2.78:1", "", nil).Code; code != 200 {
		t.Errorf("fresh address still refused one sweep after the key flood: %d", code)
	}
	t.Logf("phase 2: %d distinct addresses in %s (%.0f req/s in-process); anonymous client keys %d (max %d), overflow charges %d; heap %+.1f MiB after GC; fresh address during flood %d, after one sweep 200 (limiter clock frozen during the flood)",
		keys, keyElapsed.Round(time.Millisecond), keys/keyElapsed.Seconds(), clients, limitClientKeys, overflowed, float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20), fresh)

	// Phase 3: login flood. Freeze the login throttle clock so the exhausted
	// global ceiling stays exhausted (Argon2 under -race is slow enough for it
	// to refill in real time otherwise).
	clock := &fakeClock{t: time.Now()}
	f.handler.login.mu.Lock()
	f.handler.login.now = clock.now
	f.handler.login.mu.Unlock()
	credentials := func(email, password string) []byte {
		b, _ := json.Marshal(map[string]string{"email": email, "password": password})
		return b
	}
	home := "192.0.2.10:443"
	if w := inProcess("POST", "/v1/login", home, "", credentials("events-http@example.test", eventsPassword)); w.Code != 200 {
		t.Fatal("initial login", w.Code, w.Body.String())
	}
	var loginSent, loginPassed atomic.Int64
	loginStart := time.Now()
	var lwg sync.WaitGroup
	for g := 0; g < 16; g++ {
		lwg.Add(1)
		go func(g int) {
			defer lwg.Done()
			for i := g; i < 2000; i += 16 {
				w := inProcess("POST", "/v1/login", fmt.Sprintf("198.51.%d.%d:1", i/250, i%250), "", credentials(fmt.Sprintf("spray-%d@example.test", i), "wrong password value"))
				loginSent.Add(1)
				// 401 means the attempt passed every throttle and ran Argon2;
				// 429 is a throttle refusal or the Argon2 concurrency cap.
				if w.Code == 401 {
					loginPassed.Add(1)
				}
			}
		}(g)
	}
	lwg.Wait()
	loginElapsed := time.Since(loginStart)
	f.handler.login.mu.Lock()
	remaining := f.handler.login.global.tokens
	f.handler.login.mu.Unlock()
	if loginPassed.Load() > int64(loginGlobal.burst) || remaining >= 1 {
		t.Errorf("login flood ran Argon2 %d times (global login burst %.0f), %.1f global tokens left", loginPassed.Load(), loginGlobal.burst, remaining)
	}
	// The ceiling is exhausted: a fresh address is refused ...
	if w := inProcess("POST", "/v1/login", "192.0.2.99:1", "", credentials("mallory@example.test", eventsPassword)); w.Code != 429 {
		t.Errorf("unrecognized address admitted with the global login ceiling exhausted: %d", w.Code)
	}
	// ... but the returning user on the known address signs in.
	if w := inProcess("POST", "/v1/login", home, "", credentials("events-http@example.test", eventsPassword)); w.Code != 200 {
		t.Errorf("recognized returning user refused during login flood: %d %s", w.Code, w.Body.String())
	}
	t.Logf("phase 3: %d login attempts from 2000 addresses in %s exhausted the global login ceiling (burst %.0f); %d ran Argon2 (the rest hit the ceiling or the Argon2 concurrency cap); unrecognized address refused, recognized returning user signed in",
		loginSent.Load(), loginElapsed.Round(time.Millisecond), loginGlobal.burst, loginPassed.Load())
}

// A recognized session keeps working after logout only as an anonymous
// request; logout and password change forget the hint.
func TestLogoutForgetsSessionHint(t *testing.T) {
	f := newEventFixture(t)
	f.handler.limits = newRequestLimiter(config.DefaultRequestLimits())
	call := func(method, path string, body string) int {
		r, _ := http.NewRequestWithContext(context.Background(), method, f.server.URL+path, bytes.NewReader([]byte(body)))
		r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
		if method == "POST" {
			r.Header.Set("Origin", f.server.URL)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		}
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if call("GET", "/v1/session", "") != 200 {
		t.Fatal("session")
	}
	digest := sessionDigest(f.token)
	if _, ok := f.handler.limits.hints[digest]; !ok {
		t.Fatal("authenticated session not learned")
	}
	if call("POST", "/v1/logout", "{}") != 204 {
		t.Fatal("logout")
	}
	if _, ok := f.handler.limits.hints[digest]; ok {
		t.Fatal("logout kept the hint")
	}
	if call("GET", "/v1/session", "") != 401 {
		t.Fatal("revoked session accepted")
	}
}
