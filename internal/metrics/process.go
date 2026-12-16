package metrics

import (
	"math"
	"os"
	"runtime"
	runtimemetrics "runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Process metrics support leak and GC-pause detection during load and soak
// runs (plan §17: agent memory growth and GC pauses). Every value is read at
// scrape time from the Go runtime or /proc/self and never touches a database.
// Values that the platform cannot provide are NaN.

const maxCountedFDs = 65536

// RegisterProcessMetrics registers <prefix>_process_* and <prefix>_go_* families.
func RegisterProcessMetrics(r *Registry, prefix string) error {
	p := &processReader{}
	defs := []struct {
		name, help string
		counter    bool
		fn         func() float64
	}{
		{prefix + "_go_goroutines", "Goroutines in this process.", false, func() float64 { return float64(runtime.NumGoroutine()) }},
		{prefix + "_go_heap_objects_bytes", "Bytes occupied by live and unswept heap objects.", false, p.value("/memory/classes/heap/objects:bytes")},
		{prefix + "_go_memory_total_bytes", "Memory mapped by the Go runtime.", false, p.value("/memory/classes/total:bytes")},
		{prefix + "_go_gc_cycles_total", "Completed GC cycles.", true, p.value("/gc/cycles/total:gc-cycles")},
		{prefix + "_go_gc_pause_p99_seconds", "99th percentile stop-the-world GC pause over the process lifetime (bucket upper bound).", false, p.pause(0.99)},
		{prefix + "_go_gc_pause_max_seconds", "Largest stop-the-world GC pause bucket observed over the process lifetime.", false, p.pause(1)},
		{prefix + "_process_open_fds", "Open file descriptors in this process.", false, openFDs},
		{prefix + "_process_resident_memory_bytes", "Resident set size of this process.", false, residentBytes},
		{prefix + "_process_start_time_seconds", "Unix time at which metrics registration happened in this process.", false, constant(float64(time.Now().Unix()))},
	}
	for _, d := range defs {
		var err error
		if d.counter {
			err = r.NewCounterFunc(d.name, d.help, d.fn)
		} else {
			err = r.NewGaugeFunc(d.name, d.help, d.fn)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func constant(v float64) func() float64 { return func() float64 { return v } }

// processReader caches one runtime/metrics read per scrape window so the
// several families read in one exposition share a single sample.
type processReader struct {
	mu      sync.Mutex
	at      time.Time
	samples []runtimemetrics.Sample
	index   map[string]int
}

var processMetricNames = []string{
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/total:bytes",
	"/gc/cycles/total:gc-cycles",
	"/sched/pauses/total/gc:seconds",
}

func (p *processReader) read() {
	if p.samples == nil {
		p.index = map[string]int{}
		supported := map[string]bool{}
		for _, d := range runtimemetrics.All() {
			supported[d.Name] = true
		}
		for _, n := range processMetricNames {
			if supported[n] {
				p.index[n] = len(p.samples)
				p.samples = append(p.samples, runtimemetrics.Sample{Name: n})
			}
		}
	}
	if time.Since(p.at) < time.Second {
		return
	}
	runtimemetrics.Read(p.samples)
	p.at = time.Now()
}

func (p *processReader) sample(name string) (runtimemetrics.Value, bool) {
	i, ok := p.index[name]
	if !ok {
		return runtimemetrics.Value{}, false
	}
	return p.samples[i].Value, true
}

func (p *processReader) value(name string) func() float64 {
	return func() float64 {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.read()
		v, ok := p.sample(name)
		if !ok {
			return math.NaN()
		}
		switch v.Kind() {
		case runtimemetrics.KindUint64:
			return float64(v.Uint64())
		case runtimemetrics.KindFloat64:
			return v.Float64()
		}
		return math.NaN()
	}
}

func (p *processReader) pause(q float64) func() float64 {
	return func() float64 {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.read()
		v, ok := p.sample("/sched/pauses/total/gc:seconds")
		if !ok || v.Kind() != runtimemetrics.KindFloat64Histogram {
			return math.NaN()
		}
		return HistogramQuantile(v.Float64Histogram().Counts, v.Float64Histogram().Buckets, q)
	}
}

// HistogramQuantile returns the upper bound of the bucket containing quantile
// q of a runtime/metrics style histogram (len(buckets) == len(counts)+1). It
// returns 0 when the histogram is empty.
func HistogramQuantile(counts []uint64, buckets []float64, q float64) float64 {
	var total uint64
	for _, c := range counts {
		total += c
	}
	if total == 0 || len(buckets) != len(counts)+1 {
		return 0
	}
	target := uint64(math.Ceil(q * float64(total)))
	if target == 0 {
		target = 1
	}
	var seen uint64
	for i, c := range counts {
		seen += c
		if seen >= target {
			upper := buckets[i+1]
			if math.IsInf(upper, 1) {
				return buckets[i]
			}
			return upper
		}
	}
	return buckets[len(buckets)-1]
}

func openFDs() float64 {
	dir := "/proc/self/fd"
	if runtime.GOOS == "darwin" {
		dir = "/dev/fd"
	}
	f, err := os.Open(dir)
	if err != nil {
		return math.NaN()
	}
	defer f.Close()
	return countOpenFDs(f.Readdirnames)
}

func countOpenFDs(read func(int) ([]string, error)) float64 {
	// Include the listing handle and one extra entry to detect truncation.
	names, err := read(maxCountedFDs + 2)
	if err != nil || len(names) == 0 || len(names) > maxCountedFDs+1 {
		return math.NaN()
	}
	// The directory handle itself is one of the listed descriptors.
	return float64(len(names) - 1)
}

func residentBytes() float64 {
	if runtime.GOOS != "linux" {
		return math.NaN()
	}
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return math.NaN()
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return math.NaN()
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return math.NaN()
	}
	return float64(pages) * float64(os.Getpagesize())
}

// OpenFDs counts this process's open file descriptors from a bounded listing
// of /proc/self/fd (/dev/fd on darwin); NaN on read failure or overflow.
func OpenFDs() float64 { return openFDs() }
