package metrics

import (
	"bytes"
	"errors"
	"math"
	"sort"
	"sync"
)

// Counter is a monotonically increasing value. A nil Counter is a no-op.
type Counter struct{ v floatBits }

// Add increases the counter; negative, NaN and infinite deltas are ignored.
func (c *Counter) Add(d float64) {
	if c == nil || d < 0 || math.IsNaN(d) || math.IsInf(d, 0) {
		return
	}
	c.v.add(d)
}

// Inc adds one.
func (c *Counter) Inc() { c.Add(1) }

// Value returns the current value (zero for nil).
func (c *Counter) Value() float64 {
	if c == nil {
		return 0
	}
	return c.v.load()
}

// CounterVec is a labelled counter family.
type CounterVec struct{ *vec[Counter] }

// NewCounter registers a counter family.
func (r *Registry) NewCounter(o Opts) (*CounterVec, error) {
	if err := validateOpts(o); err != nil {
		return nil, err
	}
	c := &CounterVec{newVec(r, o, func() *Counter { return &Counter{} })}
	return c, r.register(c)
}

// MustCounter is NewCounter for constant, test-covered definitions.
func (r *Registry) MustCounter(o Opts) *CounterVec {
	c, err := r.NewCounter(o)
	if err != nil {
		panic(err)
	}
	return c
}

// With returns the counter for the label values, or nil when refused.
func (c *CounterVec) With(values ...string) *Counter { return c.with(values) }

func (c *CounterVec) info() FamilyInfo {
	return FamilyInfo{Name: c.opts.Name, Kind: "counter", Labels: append([]string(nil), c.opts.Labels...)}
}

func (c *CounterVec) write(b *bytes.Buffer) {
	writeHeader(b, c.opts.Name, c.opts.Help, "counter")
	for _, e := range c.sorted() {
		writeSample(b, c.opts.Name, c.opts.Labels, e.values, "", "", e.v.Value())
	}
}

// Gauge is a value that can go up and down. A nil Gauge is a no-op.
type Gauge struct{ v floatBits }

// Set stores v; NaN is ignored.
func (g *Gauge) Set(v float64) {
	if g == nil || math.IsNaN(v) {
		return
	}
	g.v.set(v)
}

// Add adds d; NaN is ignored.
func (g *Gauge) Add(d float64) {
	if g == nil || math.IsNaN(d) {
		return
	}
	g.v.add(d)
}

// Value returns the current value (zero for nil).
func (g *Gauge) Value() float64 {
	if g == nil {
		return 0
	}
	return g.v.load()
}

// GaugeVec is a labelled gauge family.
type GaugeVec struct{ *vec[Gauge] }

// Sample is one labelled value used by GaugeVec.Replace.
type Sample struct {
	Labels []string
	Value  float64
}

// NewGauge registers a gauge family.
func (r *Registry) NewGauge(o Opts) (*GaugeVec, error) {
	if err := validateOpts(o); err != nil {
		return nil, err
	}
	g := &GaugeVec{newVec(r, o, func() *Gauge { return &Gauge{} })}
	return g, r.register(g)
}

// MustGauge is NewGauge for constant, test-covered definitions.
func (r *Registry) MustGauge(o Opts) *GaugeVec {
	g, err := r.NewGauge(o)
	if err != nil {
		panic(err)
	}
	return g
}

// With returns the gauge for the label values, or nil when refused.
func (g *GaugeVec) With(values ...string) *Gauge { return g.with(values) }

// Replace atomically substitutes the whole family with samples, so a scrape
// never observes a partially refreshed snapshot. Samples whose labels repeat
// are summed. It returns how many samples were refused.
func (g *GaugeVec) Replace(samples []Sample) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resetLocked()
	refused := 0
	for _, s := range samples {
		if !g.validValues(s.Labels) || math.IsNaN(s.Value) {
			g.reg.refuse()
			refused++
			continue
		}
		key := seriesKey(s.Labels)
		if e := g.series[key]; e != nil {
			e.v.Add(s.Value)
			continue
		}
		if g.familyFull() || !g.reg.reserve() {
			g.reg.refuse()
			refused++
			continue
		}
		e := &entry[Gauge]{values: append([]string(nil), s.Labels...), v: &Gauge{}}
		e.v.Set(s.Value)
		g.series[key] = e
	}
	return refused
}

func (g *GaugeVec) info() FamilyInfo {
	return FamilyInfo{Name: g.opts.Name, Kind: "gauge", Labels: append([]string(nil), g.opts.Labels...)}
}

func (g *GaugeVec) write(b *bytes.Buffer) {
	writeHeader(b, g.opts.Name, g.opts.Help, "gauge")
	for _, e := range g.sorted() {
		writeSample(b, g.opts.Name, g.opts.Labels, e.values, "", "", e.v.Value())
	}
}

// Histogram counts observations into fixed buckets. A nil Histogram is a no-op.
type Histogram struct {
	mu     sync.Mutex
	upper  []float64
	counts []uint64
	count  uint64
	sum    float64
}

// Observe records v; NaN is ignored.
func (h *Histogram) Observe(v float64) {
	if h == nil || math.IsNaN(v) {
		return
	}
	i := sort.SearchFloat64s(h.upper, v)
	h.mu.Lock()
	if i < len(h.counts) {
		h.counts[i]++
	}
	h.count++
	h.sum += v
	h.mu.Unlock()
}

// Count returns the number of observations (zero for nil).
func (h *Histogram) Count() uint64 {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

// HistogramVec is a labelled fixed-bucket histogram family.
type HistogramVec struct {
	*vec[Histogram]
	upper []float64
}

// NewHistogram registers a histogram with strictly increasing finite buckets.
// The +Inf bucket is implicit.
func (r *Registry) NewHistogram(o Opts, buckets []float64) (*HistogramVec, error) {
	if err := validateOpts(o, "le"); err != nil {
		return nil, err
	}
	if len(buckets) == 0 || len(buckets) > MaxBuckets {
		return nil, errors.New("histogram requires 1..32 buckets")
	}
	for i, v := range buckets {
		if math.IsNaN(v) || math.IsInf(v, 0) || (i > 0 && v <= buckets[i-1]) {
			return nil, errors.New("histogram buckets must be finite and strictly increasing")
		}
	}
	upper := append([]float64(nil), buckets...)
	h := &HistogramVec{upper: upper}
	h.vec = newVec(r, o, func() *Histogram { return &Histogram{upper: upper, counts: make([]uint64, len(upper))} })
	return h, r.register(h)
}

// MustHistogram is NewHistogram for constant, test-covered definitions.
func (r *Registry) MustHistogram(o Opts, buckets []float64) *HistogramVec {
	h, err := r.NewHistogram(o, buckets)
	if err != nil {
		panic(err)
	}
	return h
}

// With returns the histogram for the label values, or nil when refused.
func (h *HistogramVec) With(values ...string) *Histogram { return h.with(values) }

func (h *HistogramVec) info() FamilyInfo {
	return FamilyInfo{Name: h.opts.Name, Kind: "histogram", Labels: append([]string(nil), h.opts.Labels...)}
}

func (h *HistogramVec) write(b *bytes.Buffer) {
	name := h.opts.Name
	writeHeader(b, name, h.opts.Help, "histogram")
	for _, e := range h.sorted() {
		e.v.mu.Lock()
		counts := append([]uint64(nil), e.v.counts...)
		count, sum := e.v.count, e.v.sum
		e.v.mu.Unlock()
		var cumulative uint64
		for i, upper := range h.upper {
			cumulative += counts[i]
			writeSample(b, name+"_bucket", h.opts.Labels, e.values, "le", formatFloat(upper), float64(cumulative))
		}
		writeSample(b, name+"_bucket", h.opts.Labels, e.values, "le", "+Inf", float64(count))
		writeSample(b, name+"_sum", h.opts.Labels, e.values, "", "", sum)
		writeSample(b, name+"_count", h.opts.Labels, e.values, "", "", float64(count))
	}
}

// AddBucketed merges observations that were already counted into this
// histogram's buckets elsewhere (for example by the privileged helper, whose
// counts the node agent re-exports). counts[i] is the number of new
// observations in finite bucket i alone (not cumulative), overflow the number
// above the last finite bound, and sum their total. It refuses, changing
// nothing, when the bucket layout differs or sum is negative or not finite.
func (h *Histogram) AddBucketed(counts []uint64, overflow uint64, sum float64) bool {
	if h == nil || len(counts) != len(h.upper) || math.IsNaN(sum) || math.IsInf(sum, 0) || sum < 0 {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, n := range counts {
		h.counts[i] += n
		h.count += n
	}
	h.count += overflow
	h.sum += sum
	return true
}

// Buckets returns the histogram's finite upper bounds.
func (h *HistogramVec) Buckets() []float64 { return append([]float64(nil), h.upper...) }
