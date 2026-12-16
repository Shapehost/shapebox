package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// Simulate a slow reader after the registry has built the whole response.
// Keep the writers blocked until every loopback request has returned.
type stalledScrape struct {
	*httptest.ResponseRecorder
	entered chan<- int
	release <-chan struct{}
}

func (w stalledScrape) Write(body []byte) (int, error) {
	w.entered <- w.Code
	<-w.release
	return 0, io.ErrClosedPipe
}

func TestControlPlaneMetricsScrapePressure(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	var renders atomic.Int32
	if err = m.registry.NewGaugeFunc("test_render_count", "Test only.", func() float64 { return float64(renders.Add(1)) }); err != nil {
		t.Fatal(err)
	}

	const held, burst = 4, 32
	entered := make(chan int, held)
	release := make(chan struct{})
	var writers sync.WaitGroup
	resume := sync.OnceFunc(func() { close(release); writers.Wait() })
	defer resume()
	for range held {
		writers.Go(func() {
			w := stalledScrape{httptest.NewRecorder(), entered, release}
			m.registry.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		})
	}
	for range held {
		select {
		case code := <-entered:
			if code != http.StatusOK {
				t.Fatalf("held scrape: %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("waiting for blocked scrape")
		}
	}

	server := httptest.NewServer(m.registry.Handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	var refused atomic.Int32
	var clients sync.WaitGroup
	for range burst {
		clients.Go(func() {
			resp, err := client.Get(server.URL + "/metrics")
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
			if err == nil && resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") == "1" && string(body) == "metrics busy\n" {
				refused.Add(1)
			}
		})
	}
	m.refreshOnce(t.Context(), fakeSource{counts: machines.ObservabilityCounts{OutboxPending: 37}})
	clients.Wait()
	head, err := client.Head(server.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	head.Body.Close()
	if head.StatusCode != http.StatusOK || refused.Load() != burst || renders.Load() != held {
		t.Fatalf("HEAD %d, refused %d of %d, rendered %d", head.StatusCode, refused.Load(), burst, renders.Load())
	}

	// The failed writes must release every slot. The next scrape should
	// see updates made during saturation without consuming a series refusal.
	resume()
	resp, err := client.Get(server.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "shapebox_outbox_pending_events 37\n") || renders.Load() != held+1 || m.registry.Refused() != 0 {
		t.Fatalf("scrape after release: %d, rendered %d, series refusals %d, err %v", resp.StatusCode, renders.Load(), m.registry.Refused(), err)
	}
}
