// Package metrics is a small, dependency-free registry that renders the
// Prometheus text exposition format (version 0.0.4).
//
// Every registry has a hard series cap and every family may have its own
// lower cap. A label combination that would exceed either cap, or that carries
// an invalid label value, is refused: the caller receives a nil handle whose
// methods are no-ops and the refusal is counted in
// shapebox_metrics_series_refused_total. Callers must still restrict label
// values to small fixed enumerations; the caps are a backstop, not a design.
package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const (
	// DefaultMaxSeries bounds the whole registry when NewRegistry receives 0.
	DefaultMaxSeries = 2048
	// MaxLabelValueBytes bounds every individual label value.
	MaxLabelValueBytes = 128
	// MaxLabels bounds the label dimensions of one family.
	MaxLabels = 4
	// MaxBuckets bounds the explicit upper bounds of one histogram.
	MaxBuckets = 32
)

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Opts describes one metric family.
type Opts struct {
	Name   string
	Help   string
	Labels []string
	// MaxSeries optionally lowers the family cap below the registry cap.
	MaxSeries int
}

type family interface {
	familyName() string
	info() FamilyInfo
	write(*bytes.Buffer)
}

// FamilyInfo describes one registered family for static checks (for example
// that alert rules reference only registered metrics). Kind is counter,
// gauge or histogram; Labels are the family's label names in order.
type FamilyInfo struct {
	Name   string
	Kind   string
	Labels []string
}

// Families lists every registered family in name order, including the
// registry's own refusal and series families.
func (r *Registry) Families() []FamilyInfo {
	r.mu.Lock()
	out := make([]FamilyInfo, 0, len(r.families))
	for _, f := range r.families {
		out = append(out, f.info())
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Registry owns metric families and the global series budget.
type Registry struct {
	mu        sync.Mutex
	families  map[string]family
	maxSeries int64
	series    atomic.Int64
	refused   atomic.Uint64
	scrapes   chan struct{}
}

// NewRegistry returns a registry holding at most maxSeries series in total.
func NewRegistry(maxSeries int) *Registry {
	if maxSeries <= 0 {
		maxSeries = DefaultMaxSeries
	}
	r := &Registry{families: map[string]family{}, maxSeries: int64(maxSeries), scrapes: make(chan struct{}, maxConcurrentScrapes)}
	r.mustRegisterFunc("shapebox_metrics_series_refused_total", "Label combinations refused by series caps or label validation.", "counter", func() float64 { return float64(r.refused.Load()) })
	r.mustRegisterFunc("shapebox_metrics_series", "Series currently held by this registry.", "gauge", func() float64 { return float64(r.series.Load()) })
	return r
}

// Refused reports how many label combinations have been refused.
func (r *Registry) Refused() uint64 { return r.refused.Load() }

// Series reports how many series the registry currently holds.
func (r *Registry) Series() int { return int(r.series.Load()) }

func (r *Registry) reserve() bool {
	for {
		n := r.series.Load()
		if n >= r.maxSeries {
			return false
		}
		if r.series.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (r *Registry) release(n int) { r.series.Add(-int64(n)) }

func (r *Registry) refuse() { r.refused.Add(1) }

func (r *Registry) register(f family) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.families[f.familyName()]; ok {
		return fmt.Errorf("metric %q already registered", f.familyName())
	}
	r.families[f.familyName()] = f
	return nil
}

func validateOpts(o Opts, reserved ...string) error {
	if !metricName.MatchString(o.Name) || len(o.Name) > 128 {
		return errors.New("invalid metric name")
	}
	if o.Help == "" || len(o.Help) > 512 || !utf8.ValidString(o.Help) {
		return errors.New("invalid metric help")
	}
	if len(o.Labels) > MaxLabels {
		return errors.New("too many label dimensions")
	}
	seen := map[string]bool{}
	for _, l := range o.Labels {
		if !labelName.MatchString(l) || strings.HasPrefix(l, "__") || seen[l] {
			return fmt.Errorf("invalid label name %q", l)
		}
		for _, r := range reserved {
			if l == r {
				return fmt.Errorf("reserved label name %q", l)
			}
		}
		seen[l] = true
	}
	if o.MaxSeries < 0 {
		return errors.New("invalid family series cap")
	}
	return nil
}

// ValidLabelValue reports whether v may be used as a label value. Values are
// bounded, valid UTF-8 and free of control characters.
func ValidLabelValue(v string) bool {
	if len(v) > MaxLabelValueBytes || !utf8.ValidString(v) {
		return false
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// vec holds the series of one labelled family.
type vec[T any] struct {
	reg       *Registry
	opts      Opts
	mu        sync.RWMutex
	series    map[string]*entry[T]
	newSeries func() *T
}

type entry[T any] struct {
	values []string
	v      *T
}

func newVec[T any](r *Registry, o Opts, mk func() *T) *vec[T] {
	return &vec[T]{reg: r, opts: o, series: map[string]*entry[T]{}, newSeries: mk}
}

func seriesKey(values []string) string { return strings.Join(values, "\xff") }

func (v *vec[T]) validValues(values []string) bool {
	if len(values) != len(v.opts.Labels) {
		return false
	}
	for _, s := range values {
		if !ValidLabelValue(s) {
			return false
		}
	}
	return true
}

func (v *vec[T]) familyFull() bool {
	return v.opts.MaxSeries > 0 && len(v.series) >= v.opts.MaxSeries
}

// with returns the series for values, creating it within both caps.
func (v *vec[T]) with(values []string) *T {
	if !v.validValues(values) {
		v.reg.refuse()
		return nil
	}
	key := seriesKey(values)
	v.mu.RLock()
	e := v.series[key]
	v.mu.RUnlock()
	if e != nil {
		return e.v
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if e = v.series[key]; e != nil {
		return e.v
	}
	if v.familyFull() || !v.reg.reserve() {
		v.reg.refuse()
		return nil
	}
	e = &entry[T]{values: append([]string(nil), values...), v: v.newSeries()}
	v.series[key] = e
	return e.v
}

// reset drops every series and returns their budget to the registry.
func (v *vec[T]) resetLocked() {
	v.reg.release(len(v.series))
	v.series = map[string]*entry[T]{}
}

func (v *vec[T]) sorted() []*entry[T] {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]*entry[T], 0, len(v.series))
	for _, e := range v.series {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return seriesKey(out[i].values) < seriesKey(out[j].values) })
	return out
}

func (v *vec[T]) familyName() string { return v.opts.Name }

func writeHeader(b *bytes.Buffer, name, help, kind string) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(escapeHelp(help))
	b.WriteString("\n# TYPE ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(kind)
	b.WriteByte('\n')
}

// floatBits provides lock-free float64 add/set.
type floatBits struct{ bits atomic.Uint64 }

func (f *floatBits) add(d float64) {
	for {
		old := f.bits.Load()
		next := math.Float64bits(math.Float64frombits(old) + d)
		if f.bits.CompareAndSwap(old, next) {
			return
		}
	}
}
func (f *floatBits) set(v float64) { f.bits.Store(math.Float64bits(v)) }
func (f *floatBits) load() float64 { return math.Float64frombits(f.bits.Load()) }

// funcFamily is an unlabelled family whose value is computed at scrape time.
type funcFamily struct {
	name, help, kind string
	fn               func() float64
}

func (f *funcFamily) familyName() string { return f.name }
func (f *funcFamily) info() FamilyInfo   { return FamilyInfo{Name: f.name, Kind: f.kind} }
func (f *funcFamily) write(b *bytes.Buffer) {
	writeHeader(b, f.name, f.help, f.kind)
	writeSample(b, f.name, nil, nil, "", "", f.fn())
}

func (r *Registry) mustRegisterFunc(name, help, kind string, fn func() float64) {
	if err := r.registerFunc(name, help, kind, fn); err != nil {
		panic(err)
	}
}

func (r *Registry) registerFunc(name, help, kind string, fn func() float64) error {
	if err := validateOpts(Opts{Name: name, Help: help}); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("nil metric function")
	}
	if !r.reserve() {
		r.refuse()
		return errors.New("registry series cap reached")
	}
	if err := r.register(&funcFamily{name: name, help: help, kind: kind, fn: fn}); err != nil {
		r.release(1)
		return err
	}
	return nil
}

// NewGaugeFunc registers an unlabelled gauge evaluated on every scrape. fn
// must be cheap, non-blocking and safe for concurrent use.
func (r *Registry) NewGaugeFunc(name, help string, fn func() float64) error {
	return r.registerFunc(name, help, "gauge", fn)
}

// NewCounterFunc registers an unlabelled counter evaluated on every scrape,
// for monotonic values owned elsewhere (for example a kernel counter). fn
// must be cheap, non-blocking and safe for concurrent use.
func (r *Registry) NewCounterFunc(name, help string, fn func() float64) error {
	return r.registerFunc(name, help, "counter", fn)
}

// WriteTo renders every family in deterministic name order.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	families := make([]family, 0, len(r.families))
	for _, f := range r.families {
		families = append(families, f)
	}
	r.mu.Unlock()
	sort.Slice(families, func(i, j int) bool { return families[i].familyName() < families[j].familyName() })
	var b bytes.Buffer
	for _, f := range families {
		f.write(&b)
	}
	n, err := w.Write(b.Bytes())
	return int64(n), err
}
