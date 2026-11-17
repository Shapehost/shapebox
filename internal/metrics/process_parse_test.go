package metrics

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProcessMetricsRegisterAndRender(t *testing.T) {
	r := NewRegistry(64)
	if err := RegisterProcessMetrics(r, "agents_cloud"); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	r.WriteTo(&b)
	exp, err := ParseText(&b)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, s := range exp.Samples {
		values[s.Key()] = s.Value
	}
	if values["agents_cloud_go_goroutines"] < 1 || values["agents_cloud_go_memory_total_bytes"] <= 0 || exp.Types["agents_cloud_go_gc_cycles_total"] != "counter" {
		t.Fatalf("unexpected process values %v", values)
	}
	if fds := values["agents_cloud_process_open_fds"]; !math.IsNaN(fds) && fds < 1 {
		t.Fatalf("open fds %v", fds)
	}
}

func TestHistogramQuantile(t *testing.T) {
	buckets := []float64{0, 1, 2, 4, math.Inf(1)}
	counts := []uint64{90, 9, 1, 0}
	if q := HistogramQuantile(counts, buckets, 0.5); q != 1 {
		t.Fatal(q)
	}
	if q := HistogramQuantile(counts, buckets, 0.99); q != 2 {
		t.Fatal(q)
	}
	if q := HistogramQuantile(counts, buckets, 1); q != 4 {
		t.Fatal(q)
	}
	if HistogramQuantile([]uint64{0, 0, 0, 0}, buckets, 0.5) != 0 || HistogramQuantile(counts, buckets[:2], 0.5) != 0 {
		t.Fatal("empty or malformed histogram")
	}
	if q := HistogramQuantile([]uint64{0, 0, 0, 5}, buckets, 0.5); q != 4 {
		t.Fatalf("+Inf bucket must report its finite lower bound, got %v", q)
	}
}

func TestParseTextRoundTripsRegistryOutput(t *testing.T) {
	r := NewRegistry(64)
	c := r.MustCounter(Opts{Name: "x_total", Help: "h", Labels: []string{"a"}})
	c.With("quote\" back\\ x").Add(3)
	h := r.MustHistogram(Opts{Name: "lat_seconds", Help: "h", Labels: []string{"k"}}, []float64{0.5, 1})
	h.With("v").Observe(0.7)
	var b bytes.Buffer
	r.WriteTo(&b)
	exp, err := ParseText(&b)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]float64{}
	for _, s := range exp.Samples {
		found[s.Key()] = s.Value
	}
	for k, want := range map[string]float64{
		`x_total{a="quote\" back\\ x"}`:       3,
		`lat_seconds_bucket{k="v",le="0.5"}`:  0,
		`lat_seconds_bucket{k="v",le="1"}`:    1,
		`lat_seconds_bucket{k="v",le="+Inf"}`: 1,
		`lat_seconds_count{k="v"}`:            1,
	} {
		if got, ok := found[k]; !ok || got != want {
			t.Fatalf("%s = %v (present %v); all: %v", k, got, ok, found)
		}
	}
	if exp.Types["lat_seconds"] != "histogram" {
		t.Fatal("type lost")
	}
}

func TestParseTextRejectsMalformed(t *testing.T) {
	for _, in := range []string{"bad-name 1\n", `x{a="1" 2` + "\n", `x{a=1} 2` + "\n", "x 1 2 3\n", `x{a="1",a="2"} 1` + "\n", "x notanumber\n"} {
		if _, err := ParseText(strings.NewReader(in)); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
	big := strings.Repeat("x 1\n", MaxParseBytes/4+1)
	if _, err := ParseText(strings.NewReader(big)); err == nil {
		t.Fatal("oversized exposition accepted")
	}
	if exp, err := ParseText(strings.NewReader("# HELP x y\nx 1 1700000000000\ny NaN\n")); err != nil || len(exp.Samples) != 2 || !math.IsNaN(exp.Samples[1].Value) {
		t.Fatal("timestamps or NaN not accepted", err)
	}
}

func TestHTTPInstrumentCountsActiveStreams(t *testing.T) {
	r := NewRegistry(64)
	release := make(chan struct{})
	entered := make(chan struct{})
	m, err := NewHTTPInstrument(r, "t", []string{"events", "api"}, []string{"events"}, func(req *http.Request) string { return strings.TrimPrefix(req.URL.Path, "/") })
	if err != nil {
		t.Fatal(err)
	}
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/events" {
			entered <- struct{}{}
			<-release
		}
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/events", nil))
	}()
	<-entered
	var b bytes.Buffer
	r.WriteTo(&b)
	if !strings.Contains(b.String(), `t_http_streams_active{route_class="events"} 1`) {
		t.Fatalf("active stream not counted:\n%s", b.String())
	}
	close(release)
	<-done
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api", nil))
	b.Reset()
	r.WriteTo(&b)
	if !strings.Contains(b.String(), `t_http_streams_active{route_class="events"} 0`) || strings.Contains(b.String(), `t_http_streams_active{route_class="api"}`) {
		t.Fatalf("stream gauge wrong:\n%s", b.String())
	}
}
