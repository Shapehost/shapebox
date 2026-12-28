package soak

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"hash"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
// Nonfinite filesystem, accounting and incident values invalidate the scrape. Other
// nonfinite values are dropped because JSON cannot carry them.
type Sample struct {
	InvalidHelperPIDs bool               `json:"invalid_helper_pids,omitempty"`
	InvalidFilesystem bool               `json:"invalid_filesystem,omitempty"`
	Time              time.Time          `json:"t"`
	Target            string             `json:"target"`
	Phase             string             `json:"phase"`
	OK                bool               `json:"ok"`
	Error             string             `json:"error,omitempty"`
	Values            map[string]float64 `json:"values,omitempty"`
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
	Step         string        `json:"step,omitempty"`
	ClientWindow *ClientWindow `json:"client_window,omitempty"`
}

// RecordManifest binds each JSONL file to the rows successfully appended
// by this run. An unused streams file has zero rows and the empty digest.
type RecordManifest map[string]RecordSummary

// RecordSummary describes the exact file bytes, including newlines.
type RecordSummary struct {
	Rows   int64  `json:"rows"`
	SHA256 string `json:"sha256"`
}

type recordDigest struct {
	rows   int64
	digest hash.Hash
}

// Recorder appends JSON lines in the same order used to compute each digest.
type Recorder struct {
	mu                                      sync.Mutex
	sampleDigest, eventDigest, streamDigest recordDigest
	dir                                     string
	samples                                 *os.File
	events                                  *os.File
	streams                                 *os.File // created by the first stream session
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

func (r *Recorder) write(f *os.File, v any, rec *recordDigest) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b = append(b, '\n')
	if _, err = f.Write(b); err != nil {
		return err
	}
	if rec.digest == nil {
		rec.digest = sha256.New()
	}
	rec.rows++
	rec.digest.Write(b)
	return nil
}

// Sample appends one sample.
func (r *Recorder) Sample(s Sample) error { return r.write(r.samples, s, &r.sampleDigest) }

// Event appends one event.
func (r *Recorder) Event(e Event) error { return r.write(r.events, e, &r.eventDigest) }

// Close syncs and closes all open files.
func (r *Recorder) Close() error {
	_, err := r.closeWithManifest()
	return err
}

func (r *Recorder) closeWithManifest() (RecordManifest, error) {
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
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return RecordManifest{SamplesFile: r.sampleDigest.summary(), EventsFile: r.eventDigest.summary(), StreamsFile: r.streamDigest.summary()}, nil
}

func (d recordDigest) summary() RecordSummary {
	if d.digest == nil {
		d.digest = sha256.New()
	}
	return RecordSummary{Rows: d.rows, SHA256: hex.EncodeToString(d.digest.Sum(nil))}
}

// A duplicate or nonfinite accounting observation is invalid evidence even
// when the scrape failure ratio remains within tolerance.
const (
	invalidFilesystem = "invalid_filesystem"
	invalidCapacity   = "invalid_capacity"
	invalidHolds      = "invalid_holds"
)

// Keep the scraper's fixed error categories paired with the report checks.
// An unreadable counter can otherwise disappear from every sample, and a
// duplicate can overwrite an observed incident with zero.
var incidentCounters = [...]struct{ name, metric string }{
	{"series_refused", "shapebox_metrics_series_refused_total"},
	{"helper_oom_kills", "shapebox_node_helper_cgroup_oom_kills_total"},
	{"host_oom_kills", "shapebox_node_host_oom_kills_total"},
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
	values := map[string]float64{}
	var invalidProcess [len(processGauges)]bool
	for _, v := range exp.Samples {
		if base, ok := strings.CutSuffix(v.Name, "_bucket"); ok && !s.KeepBuckets[base] {
			continue
		}
		key := v.Key()
		nonfinite := math.IsNaN(v.Value) || math.IsInf(v.Value, 0)
		if _, duplicate := values[key]; duplicate || nonfinite {
			// Do not let a later value replace an invalid process reading.
			// Keep unrelated accounting and incident evidence in this scrape.
			for i, metric := range processGauges {
				if v.Name == metric {
					invalidProcess[i] = true
				}
			}
			for _, counter := range incidentCounters {
				if v.Name == counter.metric {
					if out.Error == "" {
						out.Error = "invalid_" + counter.name
					}
				}
			}
			switch v.Name {
			case helperPIDs:
				out.InvalidHelperPIDs = true
			case "shapebox_node_filesystem_free_inodes", "shapebox_node_filesystem_free_bytes", "shapebox_node_filesystem_readable", "shapebox_node_filesystem_size_bytes":
				out.InvalidFilesystem = true
			case "shapebox_storage_holds", "shapebox_storage_holds_disk_mib":
				if out.Error == "" {
					out.Error = invalidHolds
				}
			case "shapebox_machines", "shapebox_capacity_reserved", "shapebox_capacity_allocatable",
				"shapebox_capacity_reserved_machines", "shapebox_observability_snapshot_timestamp_seconds":
				if out.Error == "" {
					out.Error = invalidCapacity
				}
			}
		}
		if nonfinite {
			continue
		}
		values[key] = v.Value
	}
	// Keep the first accounting or incident error, but finish scanning so
	// an incident outside the reporting window cannot hide a bad filesystem.
	if out.InvalidFilesystem && out.Error == "" {
		out.Error = invalidFilesystem
	}
	if out.Error != "" {
		return out
	}
	if out.InvalidHelperPIDs {
		delete(values, helperPIDs)
	}
	for i, invalid := range invalidProcess {
		if invalid {
			delete(values, processGauges[i])
		}
	}
	out.OK, out.Values = true, values
	return out
}

// Recorder.write uses json.Marshal for every floating-point measurement.
// Reject tokens that would silently underflow or round to a different
// recorded value. A null measurement cannot represent a recorded zero.
var recordNumbers = jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(raw []byte, dst *float64) error {
	v, err := strconv.ParseFloat(string(raw), 64)
	if err != nil {
		return errors.New("invalid measurement")
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("measurement differs from recorder representation")
	}
	*dst = v
	return nil
}))

// ReadSamples loads samples.jsonl.
func ReadSamples(dir string, manifests ...RecordManifest) ([]Sample, error) {
	var out []Sample
	return out, readLines(filepath.Join(dir, SamplesFile), manifests, func(b []byte) error {
		var s Sample
		if err := jsonv2.Unmarshal(b, &s, recordNumbers); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
}

// ReadEvents loads events.jsonl.
func ReadEvents(dir string, manifests ...RecordManifest) ([]Event, error) {
	var out []Event
	return out, readLines(filepath.Join(dir, EventsFile), manifests, func(b []byte) error {
		var row struct {
			Event
			Seconds *float64 `json:"seconds"`
		}
		if err := jsonv2.Unmarshal(b, &row, recordNumbers); err != nil {
			return err
		}
		if row.Seconds == nil || *row.Seconds < 0 {
			return errors.New("missing or invalid event duration")
		}
		row.Event.Seconds = *row.Seconds
		out = append(out, row.Event)
		return nil
	})
}

// Only unverified raw reads and older archives tolerate a truncated final line.
func readLines(path string, manifests []RecordManifest, fn func([]byte) error) error {
	if len(manifests) > 1 {
		return errors.New("multiple recording manifests")
	}
	var manifest RecordManifest
	if len(manifests) == 1 {
		manifest = manifests[0]
	}
	name := filepath.Base(path)
	want := manifest[name]
	if manifest != nil && name == StreamsFile && want.Rows == 0 {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || want != (recordDigest{}).summary() {
			return errors.New("unexpected stream evidence")
		}
		return nil
	}
	f, err := os.Open(path)
	if manifest != nil && name == StreamsFile && errors.Is(err, os.ErrNotExist) {
		return errors.New("missing stream evidence")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var reader io.Reader = f
	digest := sha256.New()
	if manifest != nil {
		reader = io.TeeReader(f, digest)
	}
	sc := bufio.NewScanner(reader)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	if manifest != nil {
		var rows int64
		for sc.Scan() {
			if err := fn(sc.Bytes()); err != nil {
				return err
			}
			rows++
		}
		if err := sc.Err(); err != nil {
			return err
		}
		if rows != want.Rows || hex.EncodeToString(digest.Sum(nil)) != want.SHA256 {
			return errors.New("record count or digest mismatch")
		}
		return nil
	}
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

// readRunInfo checks cleanup evidence before combining it with any peer.
// The runner always writes drain_remaining, even for zero. Keep omission
// and null distinct from a recorded zero, and reject duplicate keys.
func readRunInfo(dir string) (RunInfo, error) {
	raw, err := os.ReadFile(filepath.Join(dir, RunFile))
	if err != nil {
		return RunInfo{}, errors.New("run.json missing")
	}
	var doc struct {
		RunInfo
		DrainRemaining *int `json:"drain_remaining"`
	}
	if jsonv2.Unmarshal(raw, &doc) != nil || !doc.validManifest() {
		return RunInfo{}, errors.New("invalid run.json")
	}
	if err := doc.Stream.validateKinds(); err != nil {
		return RunInfo{}, err
	}
	if doc.DrainRemaining == nil || *doc.DrainRemaining < 0 {
		return RunInfo{}, errors.New("invalid run.json drain_remaining")
	}
	if (doc.PreservedFailure && !doc.PreserveOnFailure) || (len(doc.Preserved) > 0 && !doc.PreservedFailure) {
		return RunInfo{}, errors.New("inconsistent run.json preservation metadata")
	}
	doc.RunInfo.DrainRemaining = *doc.DrainRemaining
	return doc.RunInfo, nil
}

// Runs written before version 1 do not have a recording manifest.
func (info RunInfo) validManifest() bool {
	if info.RecordVersion == 0 {
		return info.Records == nil
	}
	if info.RecordVersion != 1 || len(info.Records) != 3 {
		return false
	}
	for _, name := range []string{SamplesFile, EventsFile, StreamsFile} {
		if _, ok := info.Records[name]; !ok {
			return false
		}
	}
	return true
}

// After per-tenant scrape validation, check the cleanup events. Every
// drain action finishes before the first final scrape, even on failure.
func (info RunInfo) drainProblem(samples []Sample, events []Event) string {
	firstFinal := info.Finished
	for _, s := range samples {
		if s.Phase != PhaseFinal {
			continue
		}
		if s.Time.Before(firstFinal) {
			firstFinal = s.Time
		}
	}
	failedDeletes := 0
	// Runner.drain finishes all snapshot deletes serially before launching
	// any machine workers. Only those workers may complete out of order.
	snapshotEnd := info.DrainStart
	// Workers can interleave, but a given machine is drained exactly once.
	last := make(map[string]Event)
	// Every labeled workload action identifies a tracked machine, even
	// when admission succeeded but the wait or guest probe failed.
	active := make(map[string]bool)
	for _, e := range events {
		if !strings.HasPrefix(e.Action, "drain_") {
			if !validMachineLabel(e.Machine) {
				if e.Machine != "" {
					return "invalid workload machine label"
				}
				switch e.Action {
				case "start", "stop", "suspend", "resume", "session", "snapshot_create", "snapshot_delete":
					return "missing workload machine label"
				case "create", "publication_restore", "snapshot_restore", "delete":
					if e.Outcome != "failure" || e.Action == "delete" {
						return "invalid workload machine label"
					}
				}
				continue
			}
			if _, draining := last[e.Machine]; draining {
				return "workload after machine drain"
			}
			if live, seen := active[e.Machine]; seen && !live {
				return "workload after machine deletion"
			}
			if _, seen := active[e.Machine]; seen && e.Outcome == "success" {
				switch e.Action {
				case "create", "publication_restore", "snapshot_restore":
					return "reused workload machine label"
				}
			}
			active[e.Machine] = e.Action != "delete" || e.Outcome != "success"
			continue
		}
		if e.Phase != PhaseDrain || e.Time.Before(info.DrainStart) || e.Time.After(firstFinal) {
			return "drain action outside cleanup interval"
		}
		if e.Outcome != "failure" && (e.Outcome != "success" || e.Error != "") {
			return "invalid drain action outcome"
		}
		if e.Action != "drain_resume" && e.Action != "drain_delete" && e.Action != "drain_snapshot_delete" {
			return "unknown drain action"
		}
		if e.Time.Before(snapshotEnd) {
			return "drain action predates preceding snapshot cleanup"
		}
		if e.Action == "drain_snapshot_delete" {
			if len(last) != 0 {
				return "snapshot cleanup after machine drain began"
			}
			// The owner is omitted by default and may already be gone.
			if e.Machine != "" && !validMachineLabel(e.Machine) {
				return "invalid snapshot drain owner label"
			}
			snapshotEnd = e.Time
		} else {
			if !validMachineLabel(e.Machine) {
				return "invalid drain machine label"
			}
			if prev, ok := last[e.Machine]; ok {
				if prev.Action != "drain_resume" || e.Action != "drain_delete" || e.Time.Before(prev.Time) {
					return "invalid machine drain order"
				}
			}
			last[e.Machine] = e
		}
		if e.Outcome == "failure" && (e.Action == "drain_delete" || e.Action == "drain_snapshot_delete") &&
			!(info.PreservedFailure && e.Machine != "" && slices.Contains(info.Preserved, e.Machine)) {
			failedDeletes++
		}
	}
	for machine, live := range active {
		_, drained := last[machine]
		if !live && drained {
			return "drain after machine deletion"
		}
		if live && !drained && !(info.PreservedFailure && slices.Contains(info.Preserved, machine)) {
			return "active machine missing drain delete"
		}
	}
	for machine, e := range last {
		if e.Action == "drain_resume" && !(info.PreservedFailure && e.Outcome == "failure" && slices.Contains(info.Preserved, machine)) {
			return "drain resume missing machine delete"
		}
	}
	// Failed resumes can be followed by successful deletes. Preserved
	// resources are excluded from the count and fail a separate check.
	if failedDeletes > info.DrainRemaining {
		return "failed drain deletes exceed drain_remaining"
	}
	return ""
}
