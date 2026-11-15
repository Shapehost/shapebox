// preview-http-fixture is an explicitly installed lab guest program, never a product service.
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
	"syscall"
	"time"

	"github.com/coder/websocket"
)

var markerPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func handler(marker string) (http.Handler, error) { return handlerWithIdleWS(marker, 0) }

func handlerWithIdleWS(marker string, idleWS time.Duration) (http.Handler, error) {
	if idleWS != 0 && idleWS != 10*time.Minute {
		return nil, fmt.Errorf("invalid idle WebSocket lifetime")
	}
	if !markerPattern.MatchString(marker) {
		return nil, fmt.Errorf("invalid fixture marker")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "invalid request", 400)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/":
			fmt.Fprintln(w, marker)
		case "/headers":
			platformCookie := false
			for _, c := range r.Cookies() {
				if c.Name == "__Host-agents-cloud" || c.Name == "__Host-agents-cloud-preview" || c.Name == "agents-cloud-dev" {
					platformCookie = true
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"marker": marker, "authorization_present": r.Header.Get("Authorization") != "", "platform_cookie_present": platformCookie, "forwarded_present": r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-For") != ""})
		case "/cookies":
			w.Header().Add("Set-Cookie", "__Host-agents-cloud-preview=guest-overwrite; Path=/; Secure; HttpOnly")
			w.Header().Add("Set-Cookie", "guest-domain=blocked; Domain=preview.test; Path=/; Secure")
			w.Header().Add("Set-Cookie", "guest-local=allowed; Path=/; Secure; SameSite=Lax")
			fmt.Fprintln(w, marker)
		case "/sw.js":
			// A valid script distinguishes gateway refusal from a missing guest path.
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintln(w, `self.addEventListener("fetch", () => {});`)
		case "/ws", "/idle-ws":
			lifetime, frames := 2*time.Minute, 64
			if r.URL.Path == "/idle-ws" {
				if idleWS == 0 {
					http.NotFound(w, r)
					return
				}
				lifetime, frames = idleWS, 128
			}
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			c.SetReadLimit(1024)
			ctx, cancel := context.WithTimeout(r.Context(), lifetime)
			defer cancel()
			for n := 0; n < frames; n++ {
				kind, payload, err := c.Read(ctx)
				if err != nil || kind != websocket.MessageText {
					return
				}
				if c.Write(ctx, websocket.MessageText, append([]byte(marker+":"), payload...)) != nil {
					return
				}
			}
		case "/stream":
			f, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "stream unavailable", 500)
				return
			}
			deadline := time.NewTimer(10 * time.Minute)
			defer deadline.Stop()
			ticks := time.NewTicker(time.Second)
			defer ticks.Stop()
			for {
				if _, err := fmt.Fprintln(w, marker); err != nil {
					return
				}
				f.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-deadline.C:
					return
				case <-ticks.C:
				}
			}
		default:
			http.NotFound(w, r)
		}
	}), nil
}
func run(ctx context.Context, marker string, idleWS time.Duration) error {
	h, err := handlerWithIdleWS(marker, idleWS)
	if err != nil {
		return err
	}
	// No user-supplied listener address, forwarding target, or filesystem endpoint.
	l, err := net.Listen("tcp4", "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer l.Close()
	slots := make(chan struct{}, 8)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			h.ServeHTTP(w, r)
		default:
			http.Error(w, "busy", 503)
		}
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 11 * time.Minute, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	err = server.Serve(l)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
func main() {
	marker := flag.String("marker", "", "required bounded lab marker")
	idleWS := flag.Duration("idle-ws-lifetime", 0, "lab idle socket lifetime: 0(disabled) or600s")
	flag.Parse()
	if flag.NArg() != 0 {
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if run(ctx, *marker, *idleWS) != nil {
		fmt.Fprintln(os.Stderr, "preview HTTP fixture unavailable")
		os.Exit(1)
	}
}
