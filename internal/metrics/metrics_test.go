package metrics

import (
	"bufio"
	"bytes"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestExpositionFormatExact(t *testing.T) {
	r := NewRegistry(64)
	c := r.MustCounter(Opts{Name: "test_requests_total", Help: "Requests with \\ and\nnewline.", Labels: []string{"route_class", "status_class"}})
	c.With("api", "2xx").Add(3)
	c.With("api", "5xx").Inc()
	c.With(`q"uo\te`, "4xx").Inc()
	g := r.MustGauge(Opts{Name: "test_nodes", Help: "Nodes.", Labels: []string{"state"}})
	g.With("Ready").Set(2)
	h := r.MustHistogram(Opts{Name: "test_latency_seconds", Help: "Latency.", Labels: []string{"route_class"}}, []float64{0.25, 1, 2.5})
	h.With("api").Observe(0.125)
	h.With("api").Observe(0.25)
	h.With("api").Observe(2)
	h.With("api").Observe(100)
	if err := r.NewGaugeFunc("test_func", "Function gauge.", func() float64 { return math.Inf(1) }); err != nil {
		t.Fatal(err)
	}
	want := `# HELP agents_cloud_metrics_series Series currently held by this registry.
# TYPE agents_cloud_metrics_series gauge
agents_cloud_metrics_series 8
# HELP agents_cloud_metrics_series_refused_total Label combinations refused by series caps or label validation.
# TYPE agents_cloud_metrics_series_refused_total counter
agents_cloud_metrics_series_refused_total 0
# HELP test_func Function gauge.
# TYPE test_func gauge
test_func +Inf
# HELP test_latency_seconds Latency.
# TYPE test_latency_seconds histogram
test_latency_seconds_bucket{route_class="api",le="0.25"} 2
test_latency_seconds_bucket{route_class="api",le="1"} 2
test_latency_seconds_bucket{route_class="api",le="2.5"} 3
test_latency_seconds_bucket{route_class="api",le="+Inf"} 4
test_latency_seconds_sum{route_class="api"} 102.375
test_latency_seconds_count{route_class="api"} 4
# HELP test_nodes Nodes.
# TYPE test_nodes gauge
test_nodes{state="Ready"} 2
# HELP test_requests_total Requests with \\ and\nnewline.
# TYPE test_requests_total counter
test_requests_total{route_class="api",status_class="2xx"} 3
test_requests_total{route_class="api",status_class="5xx"} 1
test_requests_total{route_class="q\"uo\\te",status_class="4xx"} 1
`
	if got := render(t, r); got != want {
		t.Fatalf("exposition mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// Every non-comment line must parse as `name{labels} value` per format 0.0.4.
func TestExpositionLinesParse(t *testing.T) {
	r := NewRegistry(64)
	c := r.MustCounter(Opts{Name: "x_total", Help: "x", Labels: []string{"a"}})
	c.With("line\nbreak").Inc()
	c.With("").Inc()
	h := r.MustHistogram(Opts{Name: "y_seconds", Help: "y"}, []float64{1e-3, 1e6})
	h.With().Observe(5)
	sample := regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\["\\n])*",?)*\})? (\+Inf|-Inf|NaN|[-+0-9.eE]+)$`)
	s := bufio.NewScanner(strings.NewReader(render(t, r)))
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			continue
		}
		if !sample.MatchString(line) {
			t.Fatalf("unparseable sample line %q", line)
		}
	}
}

func TestFamilySeriesCapRefusesNewLabels(t *testing.T) {
	r := NewRegistry(100)
	c := r.MustCounter(Opts{Name: "bounded_total", Help: "b", Labels: []string{"kind"}, MaxSeries: 3})
	for i := 0; i < 10; i++ {
		c.With(fmt.Sprintf("k%d", i)).Inc()
	}
	out := render(t, r)
	if strings.Count(out, "bounded_total{") != 3 {
		t.Fatalf("family cap not enforced:\n%s", out)
	}
	if r.Refused() != 7 || !strings.Contains(out, "agents_cloud_metrics_series_refused_total 7") {
		t.Fatalf("refusals not counted: %d", r.Refused())
	}
	// Existing series keep working after the cap is reached.
	c.With("k0").Inc()
	if c.With("k0").Value() != 2 {
		t.Fatal("existing series lost")
	}
	// Refused handles are safe no-ops.
	var nilCounter *Counter = c.With("k9")
	nilCounter.Inc()
	if nilCounter != nil || nilCounter.Value() != 0 {
		t.Fatal("refused handle must be nil no-op")
	}
}

func TestRegistrySeriesCapIsGlobal(t *testing.T) {
	r := NewRegistry(6) // two self-metrics + four series
	a := r.MustGauge(Opts{Name: "a", Help: "a", Labels: []string{"x"}})
	b := r.MustGauge(Opts{Name: "b", Help: "b", Labels: []string{"x"}})
	for i := 0; i < 3; i++ {
		a.With(fmt.Sprint(i)).Set(1)
		b.With(fmt.Sprint(i)).Set(1)
	}
	if r.Series() != 6 || r.Refused() != 2 {
		t.Fatalf("series=%d refused=%d", r.Series(), r.Refused())
	}
	if err := r.NewGaugeFunc("c", "c", func() float64 { return 0 }); err == nil {
		t.Fatal("function gauge must respect the global cap")
	}
}

func TestInvalidLabelValuesRefused(t *testing.T) {
	r := NewRegistry(32)
	c := r.MustCounter(Opts{Name: "v_total", Help: "v", Labels: []string{"a"}})
	for _, bad := range [][]string{{strings.Repeat("x", MaxLabelValueBytes+1)}, {"\x00"}, {"tab\there"}, {string([]byte{0xff})}, {"a", "b"}, {}} {
		if c.With(bad...) != nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if r.Refused() != 6 {
		t.Fatal("refusals", r.Refused())
	}
}

func TestGaugeReplaceIsAtomicAndReleasesBudget(t *testing.T) {
	r := NewRegistry(6)
	g := r.MustGauge(Opts{Name: "ops", Help: "ops", Labels: []string{"type", "status"}})
	if n := g.Replace([]Sample{{[]string{"a", "pending"}, 1}, {[]string{"a", "pending"}, 2}, {[]string{"b", "failed"}, 4}}); n != 0 {
		t.Fatal("refused", n)
	}
	if g.With("a", "pending").Value() != 3 {
		t.Fatal("duplicate labels must sum")
	}
	g.Replace([]Sample{{[]string{"c", "running"}, 1}})
	out := render(t, r)
	if strings.Contains(out, `type="a"`) || !strings.Contains(out, `ops{type="c",status="running"} 1`) {
		t.Fatalf("stale series retained:\n%s", out)
	}
	if r.Series() != 3 {
		t.Fatal("budget not released", r.Series())
	}
	if n := g.Replace([]Sample{{[]string{"1", "x"}, 1}, {[]string{"2", "x"}, 1}, {[]string{"3", "x"}, 1}, {[]string{"4", "x"}, 1}, {[]string{"5", "x"}, 1}}); n != 1 {
		t.Fatal("replace must respect global cap", n)
	}
}

func TestRegistrationValidation(t *testing.T) {
	r := NewRegistry(32)
	if _, err := r.NewCounter(Opts{Name: "bad-name", Help: "x"}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if _, err := r.NewCounter(Opts{Name: "ok_total", Help: ""}); err == nil {
		t.Fatal("empty help accepted")
	}
	if _, err := r.NewCounter(Opts{Name: "ok_total", Help: "x", Labels: []string{"__reserved"}}); err == nil {
		t.Fatal("reserved label accepted")
	}
	if _, err := r.NewCounter(Opts{Name: "ok_total", Help: "x", Labels: []string{"a", "a"}}); err == nil {
		t.Fatal("duplicate label accepted")
	}
	if _, err := r.NewCounter(Opts{Name: "ok_total", Help: "x", Labels: []string{"a", "b", "c", "d", "e"}}); err == nil {
		t.Fatal("too many labels accepted")
	}
	if _, err := r.NewHistogram(Opts{Name: "h", Help: "x", Labels: []string{"le"}}, []float64{1}); err == nil {
		t.Fatal("le label accepted")
	}
	for _, buckets := range [][]float64{nil, {2, 1}, {1, 1}, {math.Inf(1)}, {math.NaN()}} {
		if _, err := r.NewHistogram(Opts{Name: "h", Help: "x"}, buckets); err == nil {
			t.Fatalf("buckets %v accepted", buckets)
		}
	}
	r.MustCounter(Opts{Name: "dup_total", Help: "x"})
	if _, err := r.NewGauge(Opts{Name: "dup_total", Help: "x"}); err == nil {
		t.Fatal("duplicate family accepted")
	}
}

func TestCounterIgnoresInvalidDeltas(t *testing.T) {
	r := NewRegistry(8)
	c := r.MustCounter(Opts{Name: "c_total", Help: "c"}).With()
	c.Add(-1)
	c.Add(math.NaN())
	c.Add(math.Inf(1))
	c.Add(2.5)
	if c.Value() != 2.5 {
		t.Fatal(c.Value())
	}
}

func TestConcurrentUpdatesAndScrapes(t *testing.T) {
	r := NewRegistry(64)
	c := r.MustCounter(Opts{Name: "c_total", Help: "c", Labels: []string{"k"}})
	h := r.MustHistogram(Opts{Name: "h_seconds", Help: "h", Labels: []string{"k"}}, LatencyBuckets)
	g := r.MustGauge(Opts{Name: "g", Help: "g", Labels: []string{"k"}})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				k := fmt.Sprint(j % 4)
				c.With(k).Inc()
				h.With(k).Observe(float64(j) / 100)
				g.Replace([]Sample{{[]string{k}, float64(i)}})
				if j%50 == 0 {
					render(t, r)
				}
			}
		}(i)
	}
	wg.Wait()
	total := 0.0
	for k := 0; k < 4; k++ {
		total += c.With(fmt.Sprint(k)).Value()
	}
	if total != 4000 {
		t.Fatal("lost increments", total)
	}
}

func TestHandlerServesOnlyMetrics(t *testing.T) {
	r := NewRegistry(8)
	r.MustCounter(Opts{Name: "a_total", Help: "a"}).With().Inc()
	h := r.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != ContentType || !strings.Contains(rec.Body.String(), "a_total 1") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(rec.Code, rec.Header(), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

func TestValidateListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:9100", "[::1]:9100"} {
		if err := ValidateListen(ok, false); err != nil {
			t.Fatal(ok, err)
		}
	}
	for _, bad := range []string{"localhost:9100", "0.0.0.0:9100", "10.0.0.1:9100", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1", "127.0.0.1:09100", ":9100"} {
		if err := ValidateListen(bad, false); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if err := ValidateListen("10.0.0.1:9100", true); err != nil {
		t.Fatal("explicit opt-in rejected", err)
	}
}

func TestHTTPInstrumentBoundsClassesAndKeepsFlush(t *testing.T) {
	r := NewRegistry(128)
	inst, err := NewHTTPInstrument(r, "t", []string{"api", "events"}, []string{"events"}, func(req *http.Request) string {
		return strings.TrimPrefix(req.URL.Path, "/")
	})
	if err != nil {
		t.Fatal(err)
	}
	flushed := false
	h := inst.Wrap(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api":
			w.WriteHeader(http.StatusTeapot)
		case "/events":
			if http.NewResponseController(w).Flush() == nil {
				flushed = true
			}
		default:
			w.Write([]byte("x"))
		}
	}))
	for _, p := range []string{"/api", "/events", "/project-1234", "/machine-abcd"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}
	out := render(t, r)
	for _, want := range []string{
		`t_http_requests_total{route_class="api",status_class="4xx"} 1`,
		`t_http_requests_total{route_class="events",status_class="2xx"} 1`,
		`t_http_requests_total{route_class="other",status_class="2xx"} 2`,
		`t_http_request_duration_seconds_count{route_class="api"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "project-1234") || strings.Contains(out, `route_class="events",le=`) {
		t.Fatalf("unbounded path or streaming latency leaked:\n%s", out)
	}
	if !flushed {
		t.Fatal("flush not reachable through wrapper")
	}
}

func TestHTTPInstrumentKeepsHijack(t *testing.T) {
	r := NewRegistry(64)
	inst, err := NewHTTPInstrument(r, "t", []string{"ws"}, []string{"ws"}, func(*http.Request) string { return "ws" })
	if err != nil {
		t.Fatal(err)
	}
	hijacked := make(chan bool, 1)
	srv := httptest.NewServer(inst.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n"))
			conn.Close()
		}
		hijacked <- err == nil
	})))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if !<-hijacked {
		t.Fatal("hijack not reachable through wrapper")
	}
}

func TestBuildInfoBounded(t *testing.T) {
	r := NewRegistry(8)
	if err := RegisterBuildInfo(r, "agents_cloud", "control-plane"); err != nil {
		t.Fatal(err)
	}
	out := render(t, r)
	if !regexp.MustCompile(`agents_cloud_build_info\{component="control-plane",version="[A-Za-z0-9._+()-]+",revision="[A-Za-z0-9._+-]+",go_version="go[0-9.a-z]+"\} 1`).MatchString(out) {
		t.Fatal(out)
	}
	if boundedToken("v1 with spaces") != "unknown" || boundedToken(strings.Repeat("a", 65)) != "unknown" {
		t.Fatal("unbounded build token")
	}
}

func TestFamiliesListsEveryRegisteredFamily(t *testing.T) {
	r := NewRegistry(0)
	r.MustCounter(Opts{Name: "b_total", Help: "h", Labels: []string{"x"}})
	r.MustGauge(Opts{Name: "a", Help: "h"})
	r.MustHistogram(Opts{Name: "c_seconds", Help: "h", Labels: []string{"y", "z"}}, []float64{1})
	if err := r.NewGaugeFunc("d", "h", func() float64 { return 1 }); err != nil {
		t.Fatal(err)
	}
	got := r.Families()
	want := []FamilyInfo{
		{Name: "a", Kind: "gauge"},
		{Name: "agents_cloud_metrics_series", Kind: "gauge"},
		{Name: "agents_cloud_metrics_series_refused_total", Kind: "counter"},
		{Name: "b_total", Kind: "counter", Labels: []string{"x"}},
		{Name: "c_seconds", Kind: "histogram", Labels: []string{"y", "z"}},
		{Name: "d", Kind: "gauge"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("families %+v", got)
	}
	// The returned labels are copies.
	got[3].Labels[0] = "mutated"
	if r.Families()[3].Labels[0] != "x" {
		t.Fatal("Families exposed internal label storage")
	}
}

// AddBucketed merges counts kept elsewhere into the same layout, and refuses
// a different layout or an invalid sum without changing anything (OPS-10).
func TestHistogramAddBucketed(t *testing.T) {
	r := NewRegistry(8)
	h := r.MustHistogram(Opts{Name: "test_stage_seconds", Help: "h"}, []float64{1, 2})
	s := h.With()
	s.Observe(0.5)
	if !s.AddBucketed([]uint64{1, 2}, 3, 9.5) {
		t.Fatal("matching layout refused")
	}
	for _, bad := range []struct {
		counts []uint64
		sum    float64
	}{{[]uint64{1}, 1}, {[]uint64{1, 2, 3}, 1}, {[]uint64{1, 1}, math.NaN()}, {[]uint64{1, 1}, math.Inf(1)}, {[]uint64{1, 1}, -1}} {
		if s.AddBucketed(bad.counts, 1, bad.sum) {
			t.Fatalf("accepted %v %v", bad.counts, bad.sum)
		}
	}
	var nilHist *Histogram
	if nilHist.AddBucketed([]uint64{0, 0}, 0, 0) {
		t.Fatal("nil histogram accepted")
	}
	out := render(t, r)
	for _, want := range []string{
		`test_stage_seconds_bucket{le="1"} 2`,
		`test_stage_seconds_bucket{le="2"} 4`,
		`test_stage_seconds_bucket{le="+Inf"} 7`,
		`test_stage_seconds_sum 10`,
		`test_stage_seconds_count 7`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if got := h.Buckets(); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("buckets %v", got)
	}
	if v := OpenFDs(); !(v > 0) {
		t.Fatalf("open fds %v", v)
	}
}
