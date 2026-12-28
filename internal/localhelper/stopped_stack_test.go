package localhelper

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func stoppedStackFixture() hostruntime.StoppedStackObservation {
	return hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: strings.Repeat("a", 64)}
}

func TestStoppedStackRoute(t *testing.T) {
	calls := 0
	observe := func(ctx context.Context) (hostruntime.StoppedStackObservation, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded observation")
		}
		return stoppedStackFixture(), nil
	}
	for _, req := range []*http.Request{
		httptest.NewRequest("POST", stoppedStackPath, nil),
		httptest.NewRequest("GET", stoppedStackPath+"?", nil),
		httptest.NewRequest("GET", stoppedStackPath+"?generation=true", nil),
		httptest.NewRequest("GET", "/v1/linux-smoke/%73topped-stack", nil),
		httptest.NewRequest("GET", stoppedStackPath, strings.NewReader("{}")),
	} {
		w := httptest.NewRecorder()
		serveStoppedStack(w, req, observe)
		if w.Code != http.StatusBadRequest || calls != 0 {
			t.Fatal("accepted malformed request")
		}
	}
	request := func(ctx context.Context, op stoppedStackOperation, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		serveStoppedStack(w, httptest.NewRequestWithContext(ctx, http.MethodGet, stoppedStackPath, nil), op)
		if w.Code != code {
			t.Fatalf("status %d, want %d", w.Code, code)
		}
		var s hostruntime.StoppedStackObservation
		if code == http.StatusOK {
			if decodeHelperResponse(w.Body.Bytes(), &s) != nil || s != stoppedStackFixture() {
				t.Fatal("unexpected response")
			}
		} else if strings.Contains(w.Body.String(), stoppedStackFixture().SHA256) {
			t.Fatal("returned partial evidence on failure")
		}
	}
	request(t.Context(), nil, 404)
	for range 2 {
		request(t.Context(), observe, 200)
	}
	if calls != 2 {
		t.Fatal("cached stack observation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	request(ctx, observe, 503)
	request(t.Context(), func(context.Context) (hostruntime.StoppedStackObservation, error) {
		return stoppedStackFixture(), errors.New("unavailable")
	}, 503)
	request(t.Context(), func(context.Context) (hostruntime.StoppedStackObservation, error) {
		s := stoppedStackFixture()
		s.Scope = "generation_observation"
		return s, nil
	}, 503)
}
