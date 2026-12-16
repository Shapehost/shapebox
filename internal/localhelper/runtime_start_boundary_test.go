package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestRuntimeStartBoundsGenerationAndDispatch(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		elapsed                time.Duration
		status, checks, starts int
	}{
		{"already_canceled", 0, http.StatusConflict, 0, 0},
		{"cancel_during_generation", 0, http.StatusConflict, 1, 0},
		{"caller_deadline", time.Second, http.StatusConflict, 1, 0},
		{"grant_deadline", executiongrant.MaxLifetime, http.StatusForbidden, 1, 0},
		{"remaining_time", executiongrant.MaxLifetime - time.Nanosecond, http.StatusOK, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := runtimeObservation()
				c := runtimeCreateCommand(t, g)
				signer := sec15Signer(t)
				now := time.Now()
				grant, err := signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, now)
				if err != nil {
					t.Fatal(err)
				}
				deadline := grant.Payload.ExpiresAt
				caller := deadline.Add(time.Minute)
				if tc.name == "caller_deadline" {
					caller = now.Add(time.Second)
					deadline = caller
				}
				ctx, cancel := context.WithDeadline(context.Background(), caller)
				defer cancel()
				if tc.name == "already_canceled" {
					cancel()
				}
				manager := &runtimeFake{}
				h := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}}
				checks := 0
				h.generation = func(preflight context.Context) (hostruntime.GenerationObservation, error) {
					checks++
					if got, ok := preflight.Deadline(); !ok || !got.Equal(deadline) {
						t.Errorf("generation deadline %v, want %v", got, deadline)
					}
					if tc.name == "cancel_during_generation" {
						cancel()
					}
					time.Sleep(tc.elapsed)
					synctest.Wait()
					// A successful result can race cancellation of the calling request.
					return g, nil
				}
				w := postRuntimeWithContext(t, ctx, &h, "/v1/linux-runtime/start", RuntimeStartRequest{Command: c, Grant: grant})
				if w.Code != tc.status || checks != tc.checks || manager.starts != tc.starts {
					t.Fatal(w.Code, checks, manager.starts)
				}
			})
		})
	}
}

func postRuntimeWithContext(t *testing.T, ctx context.Context, h *runtimeHandler, path string, in any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
