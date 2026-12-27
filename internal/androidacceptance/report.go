package androidacceptance

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Assertion is one recorded check. Every check is recorded, passed or not.
type Assertion struct {
	ID       string  `json:"id"`
	Scenario string  `json:"scenario"`
	Expected string  `json:"expected"`
	Passed   bool    `json:"passed"`
	Observed string  `json:"observed"`
	Cycle    int     `json:"cycle,omitempty"`
	AtSecond float64 `json:"at_seconds"`
}

// StageTiming records, relative to machine admission, when a readiness stage
// was first observed incomplete and when a later stage was first observed.
type StageTiming struct {
	Phase           string   `json:"phase"`
	Stage           string   `json:"stage"`
	FirstObservedAt *float64 `json:"first_observed_incomplete_seconds,omitempty"`
	CompletedAt     *float64 `json:"completed_seconds,omitempty"`
}

// Cycle is one checkpoint/resume cycle.
type Cycle struct {
	Cycle               int      `json:"cycle"`
	CheckpointID        string   `json:"checkpoint_id,omitempty"`
	ResumeOperationID   string   `json:"resume_operation_id,omitempty"`
	SourceRuntimeSHA256 string   `json:"source_runtime_sha256,omitempty"`
	ResumeRuntimeSHA256 string   `json:"resume_runtime_sha256,omitempty"`
	DwellSeconds        float64  `json:"dwell_seconds,omitempty"`
	TotalSeconds        float64  `json:"total_seconds,omitempty"`
	SuspendSeconds      float64  `json:"suspend_seconds,omitempty"`
	ResumeSeconds       float64  `json:"resume_seconds,omitempty"`
	VerifySeconds       float64  `json:"verify_seconds,omitempty"`
	CollectSeconds      float64  `json:"collect_seconds,omitempty"`
	ClockSkewMS         *int64   `json:"clock_skew_ms,omitempty"`
	Passed              bool     `json:"passed"`
	Failures            []string `json:"failures,omitempty"`

	// Older reports recorded only the derived midpoint skew.
	ClockSample *ClockSample `json:"clock_sample,omitempty"`
}

// Measurement summarizes one metric. P95 is reported only with at least 20
// samples; the template forbids invented tails from small samples.
type Measurement struct {
	Metric     string    `json:"metric"`
	Unit       string    `json:"unit"`
	Conditions string    `json:"conditions"`
	Samples    int       `json:"samples"`
	Min        float64   `json:"min"`
	Median     float64   `json:"median"`
	P95        *float64  `json:"p95,omitempty"`
	Max        float64   `json:"max"`
	Values     []float64 `json:"values,omitempty"`
}

// GraphicsWindow measures consecutive complete RFB reads after one solo
// swipe. ElapsedSeconds spans the first read through the confirming read.
type GraphicsWindow struct {
	Swipe          int     `json:"swipe"`
	Frames         int     `json:"frames"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	ViewerFPS      float64 `json:"viewer_fps"`
}

// Report is the complete machine-readable run record. It contains identifiers
// and hashes only: no credentials, cookies, tickets or access-bearing URLs.
type Report struct {
	Version         int                  `json:"version"`
	Kind            string               `json:"kind"`
	RunID           string               `json:"run_id"`
	TrackerTasks    []string             `json:"tracker_tasks"`
	StartedAt       time.Time            `json:"started_at"`
	FinishedAt      time.Time            `json:"finished_at"`
	Passed          bool                 `json:"passed"`
	Identity        map[string]string    `json:"identity"`
	RequestedCycle  int                  `json:"requested_cycles"`
	Stages          []StageTiming        `json:"stages"`
	Assertions      []Assertion          `json:"assertions"`
	Cycles          []Cycle              `json:"cycles"`
	Measurements    []Measurement        `json:"measurements"`
	GraphicsWindows []GraphicsWindow     `json:"graphics_windows,omitempty"`
	Screenshots     map[string]string    `json:"screenshots_sha256,omitempty"`
	Skipped         []string             `json:"skipped,omitempty"`
	Failures        []string             `json:"failures"`
	Teardown        map[string]any       `json:"teardown"`
	samples         map[string][]float64 `json:"-"`

	// Keep the observer's echo separate from the requested operations until
	// finalization, including any extra runtimes observed while polling.
	scannedOperations []string

	minimumDwell float64

	// Effective tolerance after applying driver defaults.
	ClockToleranceMS int64 `json:"clock_tolerance_ms,omitempty"`
}

func (r *Report) sample(metric string, v float64) {
	if r.samples == nil {
		r.samples = map[string][]float64{}
	}
	r.samples[metric] = append(r.samples[metric], v)
}

var metricInfo = map[string][2]string{
	"android_boot_completed":     {"s", "machine admission to first node observation past the 'android' stage (sys.boot_completed), cold"},
	"android_ready":              {"s", "machine admission to node staged readiness 'ready', cold"},
	"android_api_describe":       {"s", "machine admission to first completed typed describe, cold"},
	"android_first_frame":        {"s", "machine admission to first complete native 720x1280 viewer frame, cold"},
	"android_cold_restart_ready": {"s", "start admission to node staged readiness 'ready' after clean stop"},
	"checkpoint_cycle":           {"s", "complete successful cycle including suspended dwell, verification and any previous checkpoint collection"},
	"checkpoint_suspend":         {"s", "suspend admission to checkpoint state 'suspended' and machine 'suspended'"},
	"checkpoint_resume":          {"s", "resume admission to checkpoint 'running' and machine 'running'"},
	"checkpoint_resume_to_frame": {"s", "resume admission to first complete viewer frame showing the restored probe state"},
	"checkpoint_collect":         {"s", "collect admission to previous checkpoint 'retired'"},
	"fork_restore_running":       {"s", "snapshot restore admission to fork machine 'running'"},
	"graphics_swipe_to_frame":    {"s", "M6-04 software graphics: swipe sent to the first complete frame showing the new probe colour (frames read back to back; a second matching frame confirms it)"},
	"graphics_frame_interval":    {"s", "M6-04 software graphics: interval between consecutive complete RFB frame reads within a single swipe, excluding the paced gesture"},
	"graphics_node_cpu_cores":    {"cores", "M6-04 software graphics: runtime helper cgroup CPU over the swipe script after viewer setup (usage_usec delta / node monotonic delta)"},

	"concurrent_swipe_to_all_confirmed": {"s", "M6-04 concurrent viewers: from the start of one swipe to two matching frames on every open viewer, read in sequence"},
}

func (r *Report) finish(now time.Time) {
	r.FinishedAt = now
	r.Measurements = nil
	names := make([]string, 0, len(r.samples))
	for k := range r.samples {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if values := r.samples[name]; len(values) > 0 {
			r.Measurements = append(r.Measurements, summarize(name, values))
		}
	}
	r.Passed = len(r.Failures) == 0
	for _, a := range r.Assertions {
		if !a.Passed {
			r.Passed = false
		}
	}
	if r.Passed && r.Kind == "android-managed-acceptance" {
		if err := r.checkCycleEvidence(); err != nil {
			r.Passed = false
			r.Failures = append(r.Failures, "checkpoint_cycles: "+err.Error())
		}
	}
}

// summarize uses the same rules for generating and reviewing a nonempty series.
func summarize(name string, values []float64) Measurement {
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	m := Measurement{Metric: name, Unit: metricInfo[name][0], Conditions: metricInfo[name][1], Samples: len(v), Min: v[0], Max: v[len(v)-1], Median: percentile(v, 50)}
	// Include both pilot cycles in the planning median. Only the
	// second cycle has collection work. Keep historical metrics unchanged.
	if name == "checkpoint_cycle" && len(v)%2 == 0 {
		m.Median = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
	if len(v) >= 20 {
		p := percentile(v, 95)
		m.P95 = &p
	}
	// Frame latency is the only checkpoint duration not stored in Cycle.
	// Retain the original order so each frame can be checked on replay.
	if len(v) <= 10 || name == "checkpoint_resume_to_frame" {
		m.Values = values
	}
	return m
}

// percentile uses nearest-rank on sorted values.
func percentile(sorted []float64, p float64) float64 {
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

func cell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

// Markdown renders the sections of docs/lab-qualification-report-template.md
// that this run fills. Sections it cannot fill remain for the operator.
func (r *Report) Markdown() string {
	var b strings.Builder
	result := "FAILED"
	if r.Passed {
		result = "PASSED"
	}
	fmt.Fprintf(&b, "# Android managed acceptance — %s\n\n", r.RunID)
	fmt.Fprintf(&b, "Generated by `cmd/android-acceptance`. Copy the tables below into the dated lab qualification report; do not edit measured values.\n\n")
	b.WriteString("## Run identity and authorization\n\n")
	fmt.Fprintf(&b, "- Run ID / result: `%s` / **%s**\n", r.RunID, result)
	fmt.Fprintf(&b, "- Tracker task IDs: %s\n", strings.Join(r.TrackerTasks, ", "))
	fmt.Fprintf(&b, "- Started / finished (UTC): %s / %s\n", r.StartedAt.UTC().Format(time.RFC3339), r.FinishedAt.UTC().Format(time.RFC3339))
	keys := make([]string, 0, len(r.Identity))
	for k := range r.Identity {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: `%s`\n", k, r.Identity[k])
	}
	b.WriteString("\n## Runtime and correctness results\n\n| Scenario | Command / run ID | Expected invariant | Actual result / evidence | Finding |\n|---|---|---|---|---|\n")
	for _, a := range r.Assertions {
		finding := "pass"
		if !a.Passed {
			finding = "**FAIL**"
		}
		scenario := a.Scenario
		if a.Cycle > 0 {
			scenario += fmt.Sprintf(" (cycle %d)", a.Cycle)
		}
		fmt.Fprintf(&b, "| %s | `%s` %s | %s | %s | %s |\n", cell(scenario), r.RunID, a.ID, cell(a.Expected), cell(a.Observed), finding)
	}
	attempted, passed := len(r.Cycles), 0
	for _, c := range r.Cycles {
		if c.Passed {
			passed++
		}
	}
	fmt.Fprintf(&b, "\nRepeated Android cycles: requested %d, attempted %d, passed %d, failed %d.\n", r.RequestedCycle, attempted, passed, attempted-passed)
	b.WriteString("\n## Staged readiness\n\n| Phase | Stage | First observed incomplete (s) | Completed (s) |\n|---|---|---|---|\n")
	f := func(v *float64) string {
		if v == nil {
			return "not observed"
		}
		return fmt.Sprintf("%.3f", *v)
	}
	for _, s := range r.Stages {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", s.Phase, s.Stage, f(s.FirstObservedAt), f(s.CompletedAt))
	}
	b.WriteString("\n## Measurements\n\n| Metric | Conditions/sample count | Result | Evidence |\n|---|---|---|---|\n")
	for _, m := range r.Measurements {
		res := fmt.Sprintf("min %.3f / median %.3f / max %.3f %s", m.Min, m.Median, m.Max, m.Unit)
		if m.P95 != nil {
			res += fmt.Sprintf(" / p95 %.3f", *m.P95)
		}
		fmt.Fprintf(&b, "| %s | %s; n=%d | %s | `%s` report.json |\n", m.Metric, cell(m.Conditions), m.Samples, res, r.RunID)
	}
	if len(r.GraphicsWindows) > 0 {
		b.WriteString("\n## RFB viewer windows\n\nEach row covers one confirmed solo swipe. Application FPS remains unknown.\n\n")
		b.WriteString("| Swipe | Complete frames | Elapsed (s) | Viewer frames/s |\n|---|---|---|---|\n")
		for _, w := range r.GraphicsWindows {
			fmt.Fprintf(&b, "| %d | %d | %g | %g |\n", w.Swipe, w.Frames, w.ElapsedSeconds, w.ViewerFPS)
		}
	}
	b.WriteString("\n## Failure analysis and cleanup\n\n")
	if len(r.Failures) == 0 {
		b.WriteString("- No failed assertion.\n")
	}
	for _, e := range r.Failures {
		fmt.Fprintf(&b, "- %s\n", cell(e))
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&b, "- Skipped: %s\n", cell(s))
	}
	fmt.Fprintf(&b, "- Teardown: %v\n", r.Teardown)
	b.WriteString("\n## Gate decision\n\n- M0/M6 decision: **not assessed** by this driver; the reviewer records it in the dated report.\n")
	return b.String()
}
