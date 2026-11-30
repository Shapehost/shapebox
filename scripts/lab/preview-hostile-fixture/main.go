// preview-hostile-fixture is an explicitly installed lab guest program for fault
// matrix V1 (BRW-23 hostile guest; docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md),
// never a product service. It listens only on 127.0.0.1:8080 inside one fixture
// guest and answers fixed paths the way a hostile preview application would:
// cookies the gateway must refuse, headers it must strip, an informational
// answer carrying a cookie, oversized and slow headers. /hits reports how many
// requests reached each path, so the client can show that the gateway refused
// a request before it reached the guest. It reads no file and runs no command.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var markerPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Paths is every fixed path; any other path is 404 and counted as "other".
var Paths = []string{"/h/cookie-domain-spaced", "/h/cookie-reserved", "/h/cookie-reserved-case", "/h/early-hints",
	"/h/strip", "/h/huge-headers", "/h/slow-headers", "/h/echo", "/h/sw.js", "/h/cross-site", "/h/foreign-origin",
	"/h/cookie-ok", "/h/hsts"}

// slowHeaders is past the gateway's 10 s ResponseHeaderTimeout
// (internal/previewgateway/gateway.go).
var slowHeaders = 12 * time.Second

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

func handler(marker string) (http.Handler, error) {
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
			h.Add("Set-Cookie", "__Host-agents-cloud-preview=guest-overwrite; Path=/; Secure; HttpOnly")
		case "/h/cookie-reserved-case":
			h.Add("Set-Cookie", "AGENTS-CLOUD-session=guest; Path=/; Secure")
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
			case <-time.After(slowHeaders):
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
		default:
			http.NotFound(w, r)
			return
		}
		fmt.Fprintln(w, marker)
	}), nil
}

func run(ctx context.Context, marker string) error {
	h, err := handler(marker)
	if err != nil {
		return err
	}
	// No user-supplied listener address, forwarding target or filesystem path.
	l, err := net.Listen("tcp4", "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer l.Close()
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err = server.Serve(l); err == http.ErrServerClosed {
		return nil
	}
	return err
}

func main() {
	marker := flag.String("marker", "", "fixture marker [A-Za-z0-9_-]{1,64}")
	lifetime := flag.Duration("lifetime", 15*time.Minute, "exit after this long (1m..30m)")
	flag.Parse()
	if flag.NArg() != 0 || *lifetime < time.Minute || *lifetime > 30*time.Minute {
		fmt.Fprintln(os.Stderr, "invalid arguments")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	ctx, done := context.WithTimeout(ctx, *lifetime)
	defer done()
	if err := run(ctx, *marker); err != nil {
		fmt.Fprintln(os.Stderr, "fixture failed")
		os.Exit(1)
	}
}
