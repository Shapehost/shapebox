package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
)

var streamSpec = guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 600000}

func streamClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		h(w, r)
	}))
	t.Cleanup(server.Close)
	c := openTest(t, server.URL, privateDir(t))
	if e := c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	return c
}

func TestStreamTicketRetriesOnlyRelayAnswers(t *testing.T) {
	old := relayBackoff
	relayBackoff = time.Millisecond
	defer func() { relayBackoff = old }()
	for _, code := range []string{"node_relay_reconnecting", "node_relay_timeout", "terminal_unavailable"} {
		t.Run(code, func(t *testing.T) {
			var tickets atomic.Int32
			c := streamClient(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/tickets") {
					var body map[string]string
					json.NewDecoder(r.Body).Decode(&body)
					if body["mode"] != "control" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
						w.WriteHeader(400)
						return
					}
					tickets.Add(1)
					w.WriteHeader(503)
					json.NewEncoder(w).Encode(map[string]string{"error": code})
					return
				}
				w.WriteHeader(404)
			})
			_, e := c.AttachTerminal(context.Background(), strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32))
			var api *APIError
			want := int32(1)
			if code != "terminal_unavailable" {
				want = 1 + relayRetries
			}
			if !errors.As(e, &api) || api.Code != code || tickets.Load() != want {
				t.Fatalf("error %v tickets %d", e, tickets.Load())
			}
		})
	}
}

func TestStreamDialSendsTicketFirstAndReportsRefusals(t *testing.T) {
	var refuse atomic.Int32
	var protocol atomic.Value
	protocol.Store(TerminalProtocol)
	received := make(chan string, 4)
	c := streamClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tickets"):
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ticket": "ticket-value", "expires_at": time.Now().Add(time.Minute)})
		case strings.HasSuffix(r.URL.Path, "/attach"):
			if s := refuse.Load(); s != 0 {
				w.WriteHeader(int(s))
				w.Write([]byte(`{"error":"terminal_capacity","scope":"project"}`))
				return
			}
			if r.Header.Get("Origin") == "" || !strings.Contains(r.Header.Get("Cookie"), "secret-cookie") {
				w.WriteHeader(401)
				return
			}
			ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol.Load().(string)}})
			if e != nil {
				return
			}
			defer ws.CloseNow()
			kind, b, e := ws.Read(r.Context())
			if e == nil && kind == websocket.MessageText {
				received <- string(b)
			}
			ws.Close(4000, "session_ended")
		default:
			w.WriteHeader(404)
		}
	})
	p, m, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	ws, e := c.AttachTerminal(context.Background(), p, m, id)
	if e != nil {
		t.Fatal(e)
	}
	if got := <-received; got != `{"ticket":"ticket-value"}` {
		t.Fatalf("first message %q", got)
	}
	_, _, e = ws.Read(context.Background())
	if websocket.CloseStatus(e) != 4000 {
		t.Fatalf("close %v", e)
	}
	refuse.Store(429)
	_, e = c.AttachTerminal(context.Background(), p, m, id)
	var refused *StreamRefusedError
	if !errors.As(e, &refused) || refused.Status != 429 || refused.Code != "terminal_capacity" || strings.Contains(e.Error(), "ticket-value") {
		t.Fatalf("refusal %v", e)
	}
	refuse.Store(0)
	protocol.Store("other-protocol")
	if _, e = c.OpenDesktopStream(context.Background(), p, m, id); e == nil || strings.Contains(e.Error(), "ticket-value") {
		t.Fatalf("protocol mismatch accepted: %v", e)
	}
}

func TestStreamRefusalWithoutBodyCode(t *testing.T) {
	c := streamClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tickets") {
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ticket": "t", "expires_at": time.Now().Add(time.Minute)})
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"Not A Token"}`))
	})
	_, e := c.OpenDesktopStream(context.Background(), strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32))
	var refused *StreamRefusedError
	if !errors.As(e, &refused) || refused.Status != 403 || refused.Code != "" || e.Error() != "stream refused before upgrade: 403" {
		t.Fatalf("refusal %v", e)
	}
}

func TestStreamTicketValidation(t *testing.T) {
	for name, body := range map[string]any{
		"empty":   map[string]any{"ticket": "", "expires_at": time.Now().Add(time.Minute)},
		"expired": map[string]any{"ticket": "t", "expires_at": time.Now().Add(-time.Second)},
		"long":    map[string]any{"ticket": strings.Repeat("t", 257), "expires_at": time.Now().Add(time.Minute)},
		"garbage": "not an object",
	} {
		t.Run(name, func(t *testing.T) {
			var dialed atomic.Bool
			c := streamClient(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/tickets") {
					w.WriteHeader(201)
					json.NewEncoder(w).Encode(body)
					return
				}
				dialed.Store(true)
				w.WriteHeader(500)
			})
			_, e := c.OpenDesktopStream(context.Background(), strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32))
			if e == nil || e.Error() != "invalid stream ticket" || dialed.Load() {
				t.Fatalf("error %v dialed %v", e, dialed.Load())
			}
		})
	}
}

func TestCreateTerminal(t *testing.T) {
	var answer atomic.Value
	answer.Store(`{"terminal":{"id":"` + strings.Repeat("7", 32) + `"},"replayed":false}`)
	var seen atomic.Value
	c := streamClient(t, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key      string            `json:"key"`
			OpenSpec guestpty.OpenSpec `json:"open_spec"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		seen.Store(in.Key)
		w.WriteHeader(202)
		w.Write([]byte(answer.Load().(string)))
	})
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	key, e := NewStreamKey()
	if e != nil || len(key) != 32 {
		t.Fatal(key, e)
	}
	if other, _ := NewStreamKey(); other == key {
		t.Fatal("keys repeat")
	}
	id, e := c.CreateTerminal(context.Background(), p, m, key, streamSpec)
	if e != nil || id != strings.Repeat("7", 32) || seen.Load() != key {
		t.Fatal(id, e)
	}
	answer.Store(`{"status":"resuming","machine":{}}`)
	if _, e = c.CreateTerminal(context.Background(), p, m, key, streamSpec); !errors.Is(e, ErrResuming) {
		t.Fatal(e)
	}
	for _, bad := range []string{`{"status":"running"}`, `{"terminal":{"id":"../x"}}`, `[]`} {
		answer.Store(bad)
		if _, e = c.CreateTerminal(context.Background(), p, m, key, streamSpec); e == nil || errors.Is(e, ErrResuming) {
			t.Fatalf("%s accepted: %v", bad, e)
		}
	}
	if _, e = c.CreateTerminal(context.Background(), p, m, "", streamSpec); e == nil {
		t.Fatal("empty key")
	}
	if _, e = c.CreateTerminal(context.Background(), p, m, key, guestpty.OpenSpec{}); e == nil {
		t.Fatal("invalid spec")
	}
	if _, e = c.CreateTerminal(context.Background(), "../p", m, key, streamSpec); e == nil {
		t.Fatal("invalid project")
	}
	if _, e = c.AttachTerminal(context.Background(), p, m, ""); e == nil {
		t.Fatal("empty terminal ID")
	}
}
