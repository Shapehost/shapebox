package localhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestGenerationGETBudget(t *testing.T) {
	for _, tc := range []struct {
		name         string
		parent, want time.Duration
		cancel       bool
	}{
		{"server limit", time.Minute, 45 * time.Second, false},
		{"shorter parent", 12 * time.Second, 12 * time.Second, false},
		{"caller canceled", time.Minute, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), tc.parent)
				defer cancel()
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/linux-smoke/generation", nil)
				w := httptest.NewRecorder()
				start := time.Now()
				serveGeneration(w, req, func(ctx context.Context) (hostruntime.GenerationObservation, error) {
					if tc.cancel {
						cancel()
					}
					<-ctx.Done()
					// Even a valid result racing with cancellation must be refused.
					return runtimeObservation(), nil
				})
				if elapsed := time.Since(start); elapsed != tc.want || w.Code != http.StatusServiceUnavailable {
					t.Fatalf("elapsed=%s status=%d", elapsed, w.Code)
				}
			})
		})
	}
}

func TestGenerationGETContention(t *testing.T) {
	// A GET arriving during a validation waits for a new one. Its deadline
	// covers both the wait and its own validation. A shorter runtime caller
	// cannot borrow the GET's budget or cancel its fresh observation.
	synctest.Test(t, func(t *testing.T) {
		first, next := runtimeObservation(), runtimeObservation()
		next.Generation.Kernel = "changed"
		next.SHA256 = next.Generation.SHA256()
		calls := 0
		observe := coalesceGeneration(func(ctx context.Context) (hostruntime.GenerationObservation, error) {
			calls++
			if calls == 1 {
				time.Sleep(8 * time.Second)
				return first, nil
			}
			select {
			case <-time.After(32 * time.Second):
				return next, nil
			case <-ctx.Done():
				return hostruntime.GenerationObservation{}, ctx.Err()
			}
		})
		start := time.Now()
		go func() {
			got, err := observe(t.Context())
			if err != nil || got.SHA256 != first.SHA256 {
				t.Error("initial observation failed")
			}
		}()
		synctest.Wait()
		short, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		go func() {
			_, err := observe(short)
			if err != context.DeadlineExceeded || time.Since(start) != 15*time.Second {
				t.Error("runtime caller lost its deadline")
			}
		}()
		synctest.Wait()
		w := httptest.NewRecorder()
		serveGeneration(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/linux-smoke/generation", nil), observe)
		synctest.Wait()
		var got hostruntime.GenerationObservation
		if calls != 2 || time.Since(start) != 40*time.Second || w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Valid() || got.SHA256 != next.SHA256 {
			t.Fatalf("calls=%d elapsed=%s status=%d", calls, time.Since(start), w.Code)
		}
	})
}

func TestGenerationClientBudgets(t *testing.T) {
	if generationTimeout != 35*time.Second || heartbeatGenerationTimeout != 50*time.Second {
		t.Fatalf("ordinary=%s heartbeat=%s", generationTimeout, heartbeatGenerationTimeout)
	}
}

func TestGenerationGETQueueConsumesBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		observe := coalesceGeneration(func(ctx context.Context) (hostruntime.GenerationObservation, error) {
			calls++
			if calls == 1 {
				time.Sleep(20 * time.Second)
				return runtimeObservation(), nil
			}
			// A second 30s observation would fit only if queuing reset the deadline.
			select {
			case <-time.After(30 * time.Second):
				return runtimeObservation(), nil
			case <-ctx.Done():
				return hostruntime.GenerationObservation{}, ctx.Err()
			}
		})
		go func() {
			if _, err := observe(t.Context()); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		start := time.Now()
		w := httptest.NewRecorder()
		serveGeneration(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/linux-smoke/generation", nil), observe)
		synctest.Wait()
		if calls != 2 || time.Since(start) != 45*time.Second || w.Code != http.StatusServiceUnavailable {
			t.Fatalf("calls=%d elapsed=%s status=%d", calls, time.Since(start), w.Code)
		}
	})
}
