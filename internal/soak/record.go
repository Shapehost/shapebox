package soak

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
)

// Phases of a run, recorded on every sample and event.
const (
	PhaseBaseline = "baseline"
	PhaseSteady   = "steady"
	PhaseDrain    = "drain"
	PhaseFinal    = "final"
)

// Sample is one scrape of one target. Values are keyed by metrics.SeriesKey.
// NaN values are dropped (JSON cannot carry them).
type Sample struct {
	Time   time.Time          `json:"t"`
	Target string             `json:"target"`
	Phase  string             `json:"phase"`
	OK     bool               `json:"ok"`
	Error  string             `json:"error,omitempty"`
	Values map[string]float64 `json:"values,omitempty"`
}

// Event is one completed workload action.
type Event struct {
	Time      time.Time `json:"t"`
	Phase     string    `json:"phase"`
	Worker    int       `json:"worker"`
	Action    string    `json:"action"`
	Machine   string    `json:"machine,omitempty"` // harness-local ordinal, not a platform ID
	Outcome   string    `json:"outcome"`
	Error     string    `json:"error,omitempty"`
	Seconds   float64   `json:"seconds"`
	Operation string    `json:"operation_id,omitempty"` // opaque, for log correlation
	// Step is the lifecycle step a canary event follows (create, stop_start,
	// checkpoint_cycle, snapshot_restore); empty for other events.
	Step string `json:"step,omitempty"`
}

// Recorder appends JSON lines to samples.jsonl and events.jsonl.
type Recorder struct {
	mu      sync.Mutex
	dir     string
	samples *os.File
	events  *os.File
	streams *os.File // created by the first stream session
}

// File names inside a run directory.
const (
	SamplesFile = "samples.jsonl"
	EventsFile  = "events.jsonl"
	RunFile     = "run.json"
	ReportJSON  = "report.json"
	ReportMD    = "report.md"
)

// OpenRecorder creates a run directory that must not already contain records.
func OpenRecorder(dir string) (*Recorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("cannot create output directory")
	}
	open := func(name string) (*os.File, error) {
		return os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	}
	s, err := open(SamplesFile)
	if err != nil {
		return nil, errors.New("output directory already holds a run; choose a new one")
	}
	e, err := open(EventsFile)
	if err != nil {
		s.Close()
		return nil, errors.New("output directory already holds a run; choose a new one")
	}
	return &Recorder{dir: dir, samples: s, events: e}, nil
}

func (r *Recorder) write(f *os.File, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err = f.Write(append(b, '\n'))
	return err
}

// Sample appends one sample.
func (r *Recorder) Sample(s Sample) error { return r.write(r.samples, s) }

// Event appends one event.
func (r *Recorder) Event(e Event) error { return r.write(r.events, e) }

// Close syncs and closes both files.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	files := []*os.File{r.samples, r.events}
	if r.streams != nil {
		files = append(files, r.streams)
	}
	for _, f := range files {
		errs = append(errs, f.Sync(), f.Close())
	}
	return errors.Join(errs...)
}

// Scraper fetches and filters one exposition per target.
type Scraper struct {
	Client      *http.Client
	KeepBuckets map[string]bool
}

// NewScraper returns a scraper with a bounded client.
func NewScraper(keep []string) *Scraper {
	k := map[string]bool{}
	for _, f := range keep {
		k[f] = true
	}
	return &Scraper{Client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, KeepBuckets: k}
}

// Scrape fetches one target. Errors are reduced to fixed categories.
func (s *Scraper) Scrape(ctx context.Context, t Target, phase string) Sample {
	out := Sample{Time: time.Now().UTC(), Target: t.Name, Phase: phase}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		out.Error = "request"
		return out
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		out.Error = "unreachable"
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		out.Error = "status"
		return out
	}
	exp, err := metrics.ParseText(resp.Body)
	if err != nil {
		out.Error = "parse"
		return out
	}
	out.OK = true
	out.Values = map[string]float64{}
	for _, v := range exp.Samples {
		if math.IsNaN(v.Value) || math.IsInf(v.Value, 0) {
			continue
		}
		if base, ok := strings.CutSuffix(v.Name, "_bucket"); ok && !s.KeepBuckets[base] {
			continue
		}
		out.Values[v.Key()] = v.Value
	}
	return out
}

// ReadSamples loads samples.jsonl.
func ReadSamples(dir string) ([]Sample, error) {
	var out []Sample
	return out, readLines(filepath.Join(dir, SamplesFile), func(b []byte) error {
		var s Sample
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
}

// ReadEvents loads events.jsonl.
func ReadEvents(dir string) ([]Event, error) {
	var out []Event
	return out, readLines(filepath.Join(dir, EventsFile), func(b []byte) error {
		var e Event
		if err := json.Unmarshal(b, &e); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
}

// readLines tolerates a truncated final line (a run killed mid-write).
func readLines(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	var pending []byte
	for sc.Scan() {
		if pending != nil {
			if err := fn(pending); err != nil {
				return err
			}
		}
		pending = append(pending[:0:0], sc.Bytes()...)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if pending != nil {
		if err := fn(pending); err != nil && !json.Valid(pending) {
			return nil
		} else if err != nil {
			return err
		}
	}
	return nil
}
