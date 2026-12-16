//go:build darwin || linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func unixResult[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(coalesceWait):
		t.Fatal("timed out waiting for Unix HTTP test result")
	}
	var zero T
	return zero
}

func TestRuntimeStartUnixCancellation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		shared       bool
		cancelMethod string
		wantStarts   int
	}{
		{"only_start", false, http.MethodPost, 0},
		{"start_leaves_heartbeat", true, http.MethodPost, 0},
		{"heartbeat_leaves_start", true, http.MethodGet, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := runtimeObservation()
			c := runtimeCreateCommand(t, g)
			signer := sec15Signer(t)
			grant, err := signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
			if err != nil {
				t.Fatal(err)
			}

			h := newCoalesceHarness()
			cleanup := make(chan struct{})
			cleaned := make(chan struct{})
			release := sync.OnceFunc(func() { close(cleanup) })
			h.c.observe = func(ctx context.Context) (hostruntime.GenerationObservation, error) {
				_, err := h.script.observe(ctx)
				if err != nil {
					<-cleanup
					if !tc.shared {
						close(cleaned)
					}
				}
				return g, err
			}
			manager := &runtimeFake{}
			start := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: h.c.observeFresh}
			completed := make(chan string, 3)
			server := &http.Server{ReadHeaderTimeout: coalesceWait, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/linux-smoke/generation" {
					serveGeneration(w, r, h.c.observeFresh)
				} else {
					start.ServeHTTP(w, r)
					if !tc.shared {
						select {
						case <-cleaned:
						default:
							completed <- "start before observer cleanup"
							return
						}
					}
				}
				completed <- r.Method
			})}
			socket := filepath.Join(shortSocketDir(t), "start.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- server.Serve(listener) }()
			t.Cleanup(func() {
				release()
				server.Close()
				if err := unixResult(t, done); !errors.Is(err, http.ErrServerClosed) {
					t.Error(err)
				}
			})
			client := &http.Client{Timeout: coalesceWait, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			}}}
			request := func(ctx context.Context, method string) <-chan error {
				t.Helper()
				path := "/v1/linux-smoke/generation"
				var data io.Reader
				if method == http.MethodPost {
					path = "/v1/linux-runtime/start"
					data = bytes.NewReader(body)
				}
				req, err := http.NewRequestWithContext(ctx, method, "http://helper.invalid"+path, data)
				if err != nil {
					t.Fatal(err)
				}
				if data != nil {
					req.Header.Set("Content-Type", "application/json")
				}
				result := make(chan error, 1)
				go func() {
					resp, err := client.Do(req)
					if err == nil {
						_, err = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						if resp.StatusCode != http.StatusOK {
							err = fmt.Errorf("%s returned %s", method, resp.Status)
						}
					}
					result <- err
				}()
				h.registered(t, 1)
				return result
			}
			checkHandler := func(want string) {
				t.Helper()
				if got := unixResult(t, completed); got != want {
					t.Fatalf("handler %s returned, want %s", got, want)
				}
			}
			// Only callers queued behind an existing check can share a fresh run.
			var blocker *scriptedValidation
			var first, survivor <-chan error
			if tc.shared {
				first = request(t.Context(), http.MethodGet)
				blocker = h.script.next(t)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			disconnected := request(ctx, tc.cancelMethod)
			other := http.MethodGet
			if tc.cancelMethod == http.MethodGet {
				other = http.MethodPost
			}
			if tc.shared {
				survivor = request(t.Context(), other)
				blocker.release <- validationOutcome{}
				if err := unixResult(t, first); err != nil {
					t.Fatal(err)
				}
				checkHandler(http.MethodGet)
			}
			run := h.script.next(t)
			cancel()
			if err := unixResult(t, disconnected); !errors.Is(err, context.Canceled) {
				t.Fatalf("disconnected client returned %v", err)
			}
			if tc.shared {
				checkHandler(tc.cancelMethod)
				if err := run.ctx.Err(); err != nil {
					t.Fatalf("shared verification ended early: %v", err)
				}
				run.release <- validationOutcome{}
				if err := unixResult(t, survivor); err != nil {
					t.Fatal(err)
				}
				checkHandler(other)
			} else {
				unixResult(t, run.returned)
				if !errors.Is(run.ctx.Err(), context.Canceled) {
					t.Fatal("abandoned verification still active")
				}
				release()
				checkHandler(http.MethodPost)
			}
			if manager.starts != tc.wantStarts {
				t.Fatalf("starts = %d, want %d", manager.starts, tc.wantStarts)
			}
			wantRuns := int64(1)
			if tc.shared {
				wantRuns++
			}
			if got := h.script.count.Load(); got != wantRuns {
				t.Fatalf("verification runs = %d, want %d", got, wantRuns)
			}
		})
	}
}
