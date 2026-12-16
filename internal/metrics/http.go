package metrics

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Allow two monitoring replicas, a soak sampler and an operator scrape.
// Share the budget across all handlers serving one registry.
const maxConcurrentScrapes = 4

// Handler serves GET/HEAD /metrics only. It performs no authentication: the
// listener must stay on loopback or an explicitly protected network.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if req.URL.Path != "/metrics" {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if req.Method == http.MethodGet {
			if req.Context().Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// WriteTo retains its entire exposition until Write returns.
			// Avoid queueing more renders behind a slow metrics client.
			select {
			case r.scrapes <- struct{}{}:
				defer func() { <-r.scrapes }()
			default:
				w.Header().Set("Retry-After", "1")
				http.Error(w, "metrics busy", http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", ContentType)
		if req.Method == http.MethodGet {
			r.WriteTo(w)
		}
	})
}

// NewServer returns a bounded plain-HTTP server for the metrics handler.
func NewServer(r *Registry) *http.Server {
	return &http.Server{
		Handler:           r.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
}

// ValidateListen accepts a literal IP host:port. Non-loopback addresses
// (including unspecified 0.0.0.0/::) require allowNonLoopback.
func ValidateListen(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("metrics listen must be host:port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return errors.New("invalid metrics listen port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("metrics listen requires a literal IP address")
	}
	if !ip.IsLoopback() && !allowNonLoopback {
		return errors.New("metrics listen must be loopback unless explicitly allowed")
	}
	return nil
}

// HTTPInstrument records request counts and latency per bounded route class.
type HTTPInstrument struct {
	requests  *CounterVec
	latency   *HistogramVec
	classify  func(*http.Request) string
	active    *GaugeVec
	classes   map[string]bool
	streaming map[string]bool
}

// LatencyBuckets are the default request latency buckets in seconds.
var LatencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// NewHTTPInstrument registers <prefix>_http_requests_total{route_class,status_class}
// and <prefix>_http_request_duration_seconds{route_class}. classify results
// outside classes are recorded as "other". Streaming classes are counted but
// excluded from the latency histogram because their duration is a session
// lifetime, not request latency.
func NewHTTPInstrument(r *Registry, prefix string, classes []string, streaming []string, classify func(*http.Request) string) (*HTTPInstrument, error) {
	if classify == nil {
		return nil, errors.New("classifier required")
	}
	allowed := map[string]bool{"other": true}
	for _, c := range classes {
		if !ValidLabelValue(c) || c == "" {
			return nil, errors.New("invalid route class")
		}
		allowed[c] = true
	}
	stream := map[string]bool{}
	for _, c := range streaming {
		stream[c] = true
	}
	limit := len(allowed) * 6
	requests, err := r.NewCounter(Opts{Name: prefix + "_http_requests_total", Help: "HTTP requests by bounded route class and status class.", Labels: []string{"route_class", "status_class"}, MaxSeries: limit})
	if err != nil {
		return nil, err
	}
	latency, err := r.NewHistogram(Opts{Name: prefix + "_http_request_duration_seconds", Help: "HTTP request latency by bounded route class, excluding streaming sessions.", Labels: []string{"route_class"}, MaxSeries: len(allowed)}, LatencyBuckets)
	if err != nil {
		return nil, err
	}
	m := &HTTPInstrument{requests: requests, latency: latency, classify: classify, classes: allowed, streaming: stream}
	if len(stream) > 0 {
		if m.active, err = r.NewGauge(Opts{Name: prefix + "_http_streams_active", Help: "Open streaming HTTP sessions (server-sent events, WebSocket) by bounded route class.", Labels: []string{"route_class"}, MaxSeries: len(stream)}); err != nil {
			return nil, err
		}
		for c := range stream {
			if allowed[c] {
				m.active.With(c).Set(0)
			}
		}
	}
	return m, nil
}

// Wrap instruments next. The wrapper exposes Unwrap so hijacking (WebSocket)
// and flushing (server-sent events) keep working through
// http.ResponseController.
func (m *HTTPInstrument) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		class := m.classify(r)
		if !m.classes[class] {
			class = "other"
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		if m.streaming[class] && m.active != nil {
			g := m.active.With(class)
			g.Add(1)
			defer g.Add(-1)
		}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		m.requests.With(class, StatusClass(status)).Inc()
		if !m.streaming[class] {
			m.latency.With(class).Observe(time.Since(start).Seconds())
		}
	})
}

// StatusClass maps an HTTP status to 1xx..5xx or "other".
func StatusClass(code int) string {
	if code >= 100 && code <= 599 {
		return strconv.Itoa(code/100) + "xx"
	}
	return "other"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController and WebSocket libraries reach the
// underlying writer for Flush and Hijack.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
