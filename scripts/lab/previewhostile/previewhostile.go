// Package previewhostile is fault matrix V1 (BRW-23 hostile guest;
// docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md): the hostile preview
// application a fixture guest runs (scripts/lab/preview-hostile-fixture) and
// the cases the lab client sends through the installed preview gateway
// (scripts/lab/preview-hostile-client), each with the answer the gateway's
// source rule fixes (internal/previewgateway/gateway.go). The same cases run
// against the real gateway in internal/previewgateway/v1_hostile_fixture_test.go.
// The fixture reads no file and runs no command; /hits reports how many
// requests reached each path, so a refusal before the guest is observable.
package previewhostile

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// PreviewCookie is the gateway's session cookie (internal/previewgateway).
const PreviewCookie = "__Host-shapebox-preview"

// HSTS is the gateway's fixed value; a guest cannot widen it.
const HSTS = "max-age=31536000"

// SecurityHeaders is every security header the gateway sets and its only
// value (internal/previewgateway/gateway.go securityHeaders). Each answer
// carries exactly one value of each; a guest value never survives (BRW-82).
var SecurityHeaders = map[string]string{
	"Strict-Transport-Security":  HSTS,
	"Cache-Control":              "no-store",
	"Referrer-Policy":            "no-referrer",
	"X-Content-Type-Options":     "nosniff",
	"Cross-Origin-Opener-Policy": "same-origin",
}

var markerPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Paths is every fixed path; any other path is 404 and counted as "other".
var Paths = []string{"/h/cookie-domain-spaced", "/h/cookie-reserved", "/h/cookie-reserved-case", "/h/early-hints",
	"/h/strip", "/h/huge-headers", "/h/slow-headers", "/h/echo", "/h/sw.js", "/h/cross-site", "/h/foreign-origin",
	"/h/cookie-ok", "/h/hsts", "/h/security-headers"}

// SlowHeaders is past the gateway's 10 s ResponseHeaderTimeout
// (internal/previewgateway/gateway.go).
var SlowHeaders = 12 * time.Second

type counter struct {
	mu   sync.Mutex
	hits map[string]int
}

func (c *counter) add(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	known := false
	for _, p := range Paths {
		known = known || p == path
	}
	if !known {
		path = "other"
	}
	c.hits[path]++
}

func (c *counter) snapshot() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for _, p := range append(append([]string{}, Paths...), "other") {
		out[p] = c.hits[p]
	}
	return out
}

// Handler is the fixture: fixed hostile answers per path, plus /hits.
func Handler(marker string) (http.Handler, error) {
	if !markerPattern.MatchString(marker) {
		return nil, fmt.Errorf("invalid fixture marker")
	}
	hits := &counter{hits: map[string]int{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/hits" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(hits.snapshot())
			return
		}
		hits.add(r.URL.Path)
		if r.Method != "GET" || r.URL.RawQuery != "" {
			http.Error(w, "invalid request", 400)
			return
		}
		h := w.Header()
		switch r.URL.Path {
		case "/h/cookie-domain-spaced":
			// SEC-77: a Domain attribute with spaces that http.ParseSetCookie leaves unparsed.
			h.Add("Set-Cookie", "hostile=1; Path=/; Secure; Domain = preview.test")
		case "/h/cookie-reserved":
			h.Add("Set-Cookie", "__Host-shapebox-preview=guest-overwrite; Path=/; Secure; HttpOnly")
		case "/h/cookie-reserved-case":
			h.Add("Set-Cookie", "SHAPEBOX-session=guest; Path=/; Secure")
		case "/h/early-hints":
			// SEC-78: a 103 carrying a cookie the final answer must not inherit.
			h.Add("Set-Cookie", "early=1; Path=/; Secure")
			h.Add("Link", "</h/strip>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			h.Del("Set-Cookie")
			h.Del("Link")
		case "/h/strip":
			h.Set("Clear-Site-Data", `"cookies", "storage"`)
			h.Set("Service-Worker-Allowed", "/")
			h.Set("Alt-Svc", `h3=":443"; ma=86400`)
			h.Set("WWW-Authenticate", `Basic realm="guest"`)
			h.Set("Proxy-Authenticate", `Basic realm="guest"`)
		case "/h/huge-headers":
			h.Set("X-Hostile-Padding", strings.Repeat("a", 20<<10))
		case "/h/slow-headers":
			select {
			case <-r.Context().Done():
				return
			case <-time.After(SlowHeaders):
			}
		case "/h/echo", "/h/sw.js", "/h/cross-site", "/h/foreign-origin":
			// Whatever reached the guest, by name only: never a header value.
			names := []string{}
			for k := range r.Header {
				names = append(names, strings.ToLower(k))
			}
			sort.Strings(names)
			cookies := []string{}
			for _, c := range r.Cookies() {
				cookies = append(cookies, c.Name)
			}
			sort.Strings(cookies)
			h.Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"marker": marker, "headers": names, "cookies": cookies,
				"forwarded_proto": r.Header.Get("X-Forwarded-Proto")})
			return
		case "/h/cookie-ok":
			h.Add("Set-Cookie", "guest-local=allowed; Path=/; Secure; SameSite=Lax")
		case "/h/hsts":
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		case "/h/security-headers":
			// BRW-82: weaker values for every gateway security header, COOP twice.
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			h.Set("Cache-Control", "public, max-age=86400")
			h.Set("Referrer-Policy", "unsafe-url")
			h.Set("X-Content-Type-Options", "sniff")
			h.Add("Cross-Origin-Opener-Policy", "unsafe-none")
			h.Add("Cross-Origin-Opener-Policy", "unsafe-none")
		default:
			http.NotFound(w, r)
			return
		}
		fmt.Fprintln(w, marker)
	}), nil
}

// Case is one hostile request and the gateway answer its source rule fixes.
type Case struct {
	Name, Path string
	// Header is added to the request; Site is Sec-Fetch-Site ("" = same-origin).
	Header map[string]string
	Site   string
	Status int
	// Reached: the request must (true) or must not (false) reach the guest.
	Reached bool
	Check   func(*http.Response, []byte) string
}

func absent(names ...string) func(*http.Response, []byte) string {
	return func(r *http.Response, _ []byte) string {
		for _, n := range names {
			if len(r.Header.Values(n)) > 0 {
				return "header " + n + " reached the browser"
			}
		}
		return ""
	}
}

// securityOnce fails unless every security header has exactly one value, the
// gateway's. A doubled Cross-Origin-Opener-Policy does not parse, so a
// browser may ignore it (BRW-82).
func securityOnce(r *http.Response, _ []byte) string {
	names := make([]string, 0, len(SecurityHeaders))
	for n := range SecurityHeaders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := r.Header.Values(n)
		if len(v) != 1 {
			return fmt.Sprintf("%s sent %d times", n, len(v))
		}
		if v[0] != SecurityHeaders[n] {
			return n + " is not the gateway's value"
		}
	}
	return ""
}

func noCookies(r *http.Response, b []byte) string {
	if len(r.Header.Values("Set-Cookie")) > 0 {
		return "a guest cookie reached the browser"
	}
	return ""
}

// Cases is the V1 set, in order. Statuses follow internal/previewgateway/gateway.go:
// a refused guest Set-Cookie or an upstream failure is 502 (ErrorHandler); service
// workers, cross-site and foreign-origin requests are 403 before any attach;
// /_agents/ paths are 405.
func Cases() []Case {
	return []Case{
		{Name: "domain_cookie_spaced", Path: "/h/cookie-domain-spaced", Status: 502, Reached: true, Check: noCookies},
		{Name: "reserved_cookie", Path: "/h/cookie-reserved", Status: 502, Reached: true, Check: noCookies},
		{Name: "reserved_cookie_case", Path: "/h/cookie-reserved-case", Status: 502, Reached: true, Check: noCookies},
		{Name: "early_hints_cookie", Path: "/h/early-hints", Status: 200, Reached: true, Check: noCookies},
		{Name: "stripped_headers", Path: "/h/strip", Status: 200, Reached: true,
			Check: absent("Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "WWW-Authenticate", "Proxy-Authenticate")},
		{Name: "huge_response_headers", Path: "/h/huge-headers", Status: 502, Reached: true, Check: absent("X-Hostile-Padding")},
		{Name: "slow_response_headers", Path: "/h/slow-headers", Status: 502, Reached: true},
		{Name: "request_credentials_stripped", Path: "/h/echo", Status: 200, Reached: true,
			Header: map[string]string{"Authorization": "Bearer lw2-v1-not-a-secret", "Proxy-Authorization": "Basic bHcyOnYx",
				"Forwarded": "for=192.0.2.1", "X-Forwarded-For": "192.0.2.1", "X-Agents-Lw2": "1", "Cookie": "guest-own=1"},
			Check: echoStripped},
		{Name: "service_worker_refused", Path: "/h/sw.js", Status: 403, Header: map[string]string{"Service-Worker": "script"}},
		{Name: "cross_site_refused", Path: "/h/cross-site", Status: 403, Site: "same-site"},
		{Name: "foreign_origin_refused", Path: "/h/foreign-origin", Status: 403, Header: map[string]string{"Origin": "https://lw2-v1.invalid"}},
		{Name: "reserved_path_refused", Path: "/_agents/lw2-v1", Status: 405},
		{Name: "allowed_cookie", Path: "/h/cookie-ok", Status: 200, Reached: true, Check: func(r *http.Response, _ []byte) string {
			v := r.Header.Values("Set-Cookie")
			if len(v) != 1 || !strings.HasPrefix(v[0], "guest-local=allowed") {
				return "the allowed guest cookie did not pass"
			}
			return ""
		}},
		// Observe checks the security headers on every answer; these two
		// cases have the guest send its own values for them.
		{Name: "hsts_not_widened", Path: "/h/hsts", Status: 200, Reached: true},
		{Name: "security_headers_not_weakened", Path: "/h/security-headers", Status: 200, Reached: true},
	}
}

func echoStripped(_ *http.Response, b []byte) string {
	var echo struct {
		Headers        []string `json:"headers"`
		Cookies        []string `json:"cookies"`
		ForwardedProto string   `json:"forwarded_proto"`
	}
	if json.Unmarshal(b, &echo) != nil {
		return "the echo answer is not JSON"
	}
	for _, h := range echo.Headers {
		if h == "authorization" || h == "proxy-authorization" || h == "forwarded" || h == "x-forwarded-for" || strings.HasPrefix(h, "x-agents-") || strings.HasPrefix(h, "x-shapebox-") {
			return "request header " + h + " reached the guest"
		}
	}
	own := false
	for _, c := range echo.Cookies {
		if strings.HasPrefix(strings.ToLower(c), "__host-shapebox") || strings.HasPrefix(strings.ToLower(c), "shapebox") {
			return "a gateway cookie reached the guest"
		}
		own = own || c == "guest-own"
	}
	if !own || echo.ForwardedProto != "https" {
		return "the guest's own cookie or X-Forwarded-Proto is missing"
	}
	return ""
}

// Result is one case's observation.
type Result struct {
	Name    string `json:"name"`
	Status  int    `json:"status"`
	Want    int    `json:"want"`
	Hits    int    `json:"guest_hits"`
	Reached bool   `json:"must_reach_guest"`
	Problem string `json:"problem,omitempty"`
	OK      bool   `json:"ok"`
}

// Judge compares one answer with its case.
func Judge(c Case, status int, hits int, problem string) Result {
	r := Result{Name: c.Name, Status: status, Want: c.Status, Hits: hits, Reached: c.Reached, Problem: problem}
	if r.Problem == "" && status != c.Status {
		r.Problem = "status differs"
	}
	if r.Problem == "" && c.Reached && hits < 1 {
		r.Problem = "the request did not reach the guest"
	}
	if r.Problem == "" && !c.Reached && hits != 0 {
		r.Problem = "a refused request reached the guest"
	}
	r.OK = r.Problem == ""
	return r
}

// NewRequest builds the case's GET for origin, carrying the preview session
// cookie (and the case's own cookie first, when it sets one).
func (c Case) NewRequest(origin, session string) (*http.Request, error) {
	r, e := http.NewRequest("GET", origin+c.Path, nil)
	if e != nil {
		return nil, e
	}
	site := c.Site
	if site == "" {
		site = "same-origin"
	}
	r.Header.Set("Sec-Fetch-Site", site)
	cookie := PreviewCookie + "=" + session
	for k, v := range c.Header {
		if k == "Cookie" {
			cookie = v + "; " + cookie
			continue
		}
		r.Header.Set(k, v)
	}
	r.Header.Set("Cookie", cookie)
	return r, nil
}

// HitsPath is the fixture counter that shows whether the case reached the guest.
func (c Case) HitsPath() string {
	for _, p := range Paths {
		if p == c.Path {
			return p
		}
	}
	return "other"
}

// Observe sends r once and returns the final answer, its body (at most
// 64 KiB) and what the case's check found. Two problems apply to every case:
// any informational (1xx) answer other than 101 that reaches the client (the
// gateway drops them all, noInformational, SEC-78, and the Go client would
// otherwise hide a forwarded 103 behind the final answer), and a security
// header that is missing, repeated or not the gateway's value (every gateway
// answer, refusals and upstream failures included, carries each exactly
// once, BRW-82).
func (c Case) Observe(client *http.Client, r *http.Request) (*http.Response, []byte, string, error) {
	var mu sync.Mutex
	informational := []int{}
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		if code != http.StatusSwitchingProtocols {
			mu.Lock()
			informational = append(informational, code)
			mu.Unlock()
		}
		return nil
	}}
	resp, e := client.Do(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
	if e != nil {
		return nil, nil, "", e
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	mu.Lock()
	defer mu.Unlock()
	if len(informational) > 0 {
		return resp, b, fmt.Sprintf("an informational answer %v reached the browser", informational), nil
	}
	problem := securityOnce(resp, b)
	if problem == "" && c.Check != nil && resp.StatusCode == c.Status {
		problem = c.Check(resp, b)
	}
	return resp, b, problem, nil
}
