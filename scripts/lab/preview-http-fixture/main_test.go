package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestFixedPathsAndMarkerValidation(t *testing.T) {
	for _, m := range []string{"", "with space", strings.Repeat("x", 65), "a\nb"} {
		if _, e := handler(m); e == nil {
			t.Fatal(m)
		}
	}
	h, e := handler("fixture-A")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		method, path string
		code         int
	}{{"GET", "/", 200}, {"GET", "/file", 404}, {"POST", "/", 400}, {"GET", "/?url=evil", 400}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code {
			t.Fatal(tc, w.Code)
		}
		if tc.code == 200 && w.Body.String() != "fixture-A\n" {
			t.Fatal(w.Body.String())
		}
	}
}

func TestWebSocketEchoAndBinaryRefusal(t *testing.T) {
	h, _ := handler("guest-A")
	s := httptest.NewServer(h)
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err = c.Write(ctx, websocket.MessageText, []byte("probe")); err != nil {
		t.Fatal(err)
	}
	kind, body, err := c.Read(ctx)
	if err != nil || kind != websocket.MessageText || string(body) != "guest-A:probe" {
		t.Fatal(kind, string(body), err)
	}
	if err = c.Write(ctx, websocket.MessageBinary, []byte("refused")); err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.Read(ctx); err == nil {
		t.Fatal("binary message accepted")
	}
}

func TestHeaderProbeReportsPresenceWithoutEchoingValues(t *testing.T) {
	h, _ := handler("guest-B")
	r := httptest.NewRequest("GET", "/headers", nil)
	r.Header.Set("Authorization", "synthetic-sensitive-value")
	r.Header.Set("Forwarded", "for=synthetic-address")
	r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud-preview", Value: "synthetic-cookie-value"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var result map[string]any
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result["authorization_present"] != true || result["platform_cookie_present"] != true || result["forwarded_present"] != true {
		t.Fatal("presence probe failed")
	}
	if strings.Contains(w.Body.String(), "synthetic") {
		t.Fatal("probe echoed sensitive values")
	}
}
func TestStreamFlushesAndJoinsCancellation(t *testing.T) {
	h, _ := handler("tick")
	ctx, cancel := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	done := make(chan struct{})
	cancel()
	go func() { h.ServeHTTP(w, httptest.NewRequest("GET", "/stream", nil).WithContext(ctx)); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream failed to join")
	}
	if !w.Flushed || w.Body.String() != "tick\n" {
		t.Fatal("missing initial flushed marker")
	}
}

func TestIdleWebSocketRequiresExplicitLifetimeAndBoundsFrames(t *testing.T) {
	for _, duration := range []time.Duration{time.Second, 2 * time.Minute, 11 * time.Minute, -time.Second} {
		if _, e := handlerWithIdleWS("idle", duration); e == nil {
			t.Fatal("unsupported lifetime accepted")
		}
	}
	ordinary, _ := handler("idle")
	w := httptest.NewRecorder()
	ordinary.ServeHTTP(w, httptest.NewRequest("GET", "/idle-ws", nil))
	if w.Code != 404 {
		t.Fatal("idle endpoint enabled by default")
	}
	h, e := handlerWithIdleWS("idle", 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/idle-ws", nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	for n := 0; n < 128; n++ {
		if e = c.Write(ctx, websocket.MessageText, []byte("passive")); e != nil {
			t.Fatal("echo write", n, e)
		}
		kind, b, e := c.Read(ctx)
		if e != nil || kind != websocket.MessageText || string(b) != "idle:passive" {
			t.Fatal("echo", n, e)
		}
	}
	if _, _, e = c.Read(ctx); e == nil {
		t.Fatal("frame bound not enforced")
	}
}
