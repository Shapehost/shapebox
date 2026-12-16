package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type failedScrapeWriter struct {
	*httptest.ResponseRecorder
	write func([]byte) (int, error)
}

func (w failedScrapeWriter) Write(b []byte) (int, error) { return w.write(b) }

func TestScrapeSlotReleasedOnFailure(t *testing.T) {
	r := NewRegistry(8)
	renders := 0
	if err := r.NewGaugeFunc("render_count", "Test only.", func() float64 { renders++; return float64(renders) }); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"before render", "cancel during write", "broken pipe"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
			before := renders
			if mode == "before render" {
				cancel()
			}
			w := failedScrapeWriter{httptest.NewRecorder(), func(b []byte) (int, error) {
				if mode == "before render" || len(r.scrapes) != 1 || len(b) == 0 {
					t.Fatal("unexpected response write")
				}
				if mode == "cancel during write" {
					cancel()
					return 0, ctx.Err()
				}
				return 0, io.ErrClosedPipe
			}}
			r.Handler().ServeHTTP(w, req)
			if len(r.scrapes) != 0 || (mode == "before render" && (renders != before || w.Code != http.StatusServiceUnavailable)) ||
				(mode != "before render" && renders != before+1) {
				t.Fatal("incorrect scrape accounting")
			}
			ok := httptest.NewRecorder()
			r.Handler().ServeHTTP(ok, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if ok.Code != http.StatusOK || ok.Header().Get("Content-Type") != ContentType || ok.Body.Len() == 0 || len(r.scrapes) != 0 {
				t.Fatal("normal scrape did not recover")
			}
		})
	}
}
