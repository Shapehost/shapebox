//go:build integration

package httpapi

import (
	"context"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTerminalHTTPUsesSessionAndCSRFBoundary(t *testing.T) {
	f := newEventFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := terminalrelay.New(ctx)
	defer broker.Close()
	f.handler.terminalBroker = broker
	f.handler.terminalContext = ctx
	f.handler.terminalSlots = streamlimit.New(terminalStreamCapacity, streamlimit.DefaultShares())
	f.handler.machines = machines.NewStoreWithSigner(f.db, nil)
	path := f.server.URL + "/v1/projects/" + f.project + "/machines/" + strings.Repeat("a", 32) + "/terminals"
	for _, tc := range []struct {
		name, origin, cookie, csrf string
		code                       int
	}{
		{"missing-origin", "", f.token, auth.CSRF(f.token), 403},
		{"wrong-origin", "https://other.example", f.token, auth.CSRF(f.token), 403},
		{"missing-cookie", f.server.URL, "", auth.CSRF(f.token), 401},
		{"missing-csrf", f.server.URL, f.token, "", 403},
		{"wrong-csrf", f.server.URL, f.token, "wrong", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := http.NewRequest(http.MethodPost, path, strings.NewReader(`{"key":"test","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":1000,"max_lifetime_ms":10000}}`))
			if e != nil {
				t.Fatal(e)
			}
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", tc.csrf)
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: tc.cookie})
			}
			resp, e := http.DefaultClient.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tc.code {
				t.Fatal(resp.StatusCode)
			}
		})
	}
	// Strict decoding must reject browser-supplied authority, before admission.
	r, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(`{"key":"test","agent_epoch":"forged","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":1000,"max_lifetime_ms":10000}}`))
	r.Header.Set("Origin", f.server.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
	r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal("browser authority accepted", resp.StatusCode)
	}
}
