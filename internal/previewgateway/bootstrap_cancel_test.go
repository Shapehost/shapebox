package previewgateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

type cancelBootstrapAuthority struct {
	*fakeAuthority
	cancel context.CancelFunc
	err    error
}

func (a *cancelBootstrapAuthority) ConsumePreviewTicket(ctx context.Context, token, host string) (machines.PreviewSession, error) {
	a.cancel()
	select {
	case <-ctx.Done():
		a.err = ctx.Err()
	case <-time.After(time.Second):
	}
	// A store may return success concurrently with cancellation.
	return a.fakeAuthority.ConsumePreviewTicket(ctx, token, host)
}

func TestBootstrapCancellation(t *testing.T) {
	for _, source := range []string{"gateway", "request"} {
		for _, stage := range []string{"before", "during"} {
			t.Run(source+"/"+stage, func(t *testing.T) {
				g, f, host := testGateway(t)
				r := bootstrapRequest(host, "127.0.0.1:1234", "secret-ticket")
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if source == "gateway" {
					g.ctx = ctx
				} else {
					r = r.WithContext(ctx)
				}
				a := &cancelBootstrapAuthority{fakeAuthority: f, cancel: cancel}
				g.store = a
				if stage == "before" {
					cancel()
				}
				w := serveGateway(g, r)
				if w.Code != http.StatusForbidden || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatal("canceled bootstrap released a session", w.Code)
				}
				if stage == "before" {
					if f.consumed != 0 {
						t.Fatal("already canceled bootstrap reached the store")
					}
				} else if f.consumed != 1 || a.err != context.Canceled {
					t.Fatal("redemption missed cancellation", f.consumed, a.err)
				}
			})
		}
	}
}

func TestBootstrapShutdownWhileLearningSession(t *testing.T) {
	g, f, host := testGateway(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.ctx = ctx
	limits, err := newLimiter(smallPreviewLimits())
	if err != nil {
		t.Fatal(err)
	}
	g.limits = limits
	limits.now = func() time.Time {
		cancel()
		return time.Now()
	}
	r := bootstrapRequest(host, "127.0.0.1:1234", "secret-ticket")
	w := httptest.NewRecorder()
	g.bootstrap(w, r, host)
	if f.consumed != 1 || ctx.Err() != context.Canceled || w.Code != http.StatusForbidden ||
		len(w.Header().Values("Set-Cookie")) != 0 || len(limits.hints) != 0 {
		t.Fatal("shutdown during session learning", f.consumed, ctx.Err(), w.Code, len(limits.hints))
	}
}
