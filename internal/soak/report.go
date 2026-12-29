package soak

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
)

// Check is one leak or health assertion.
type Check struct {
	Name     string  `json:"name"`
	Target   string  `json:"target,omitempty"`
	Status   string  `json:"status"` // pass, fail, skipped
	Baseline float64 `json:"baseline,omitempty"`
	Final    float64 `json:"final,omitempty"`
	Limit    string  `json:"limit,omitempty"`
	Detail   string  `json:"detail,omitempty"`
}

// ActionStats summarises client-observed action latency.
type ActionStats struct {
	Action   string  `json:"action"`
	Count    int     `json:"count"`
	Failures int     `json:"failures"`
	P50      float64 `json:"p50_seconds"`
	P90      float64 `json:"p90_seconds"`
	P99      float64 `json:"p99_seconds"`
	Max      float64 `json:"max_seconds"`
	// Errors counts failures by bounded category.
	Errors map[string]int `json:"errors,omitempty"`
}

// LatencyStats summarises one server-side histogram series over the run.
type LatencyStats struct {
	Target string            `json:"target"`
	Family string            `json:"family"`
	Labels map[string]string `json:"labels,omitempty"`
	Count  float64           `json:"count"`
	Mean   float64           `json:"mean_seconds"`
	P50    float64           `json:"p50_seconds"`
	P90    float64           `json:"p90_seconds"`
	P99    float64           `json:"p99_seconds"`

	// An overflow rank exceeds the recorded finite boundary. Keep the
	// historical seconds field as that boundary, now a strict lower bound.
	P50Overflow bool `json:"p50_overflow,omitempty"`
	P90Overflow bool `json:"p90_overflow,omitempty"`
	P99Overflow bool `json:"p99_overflow,omitempty"`
}

// Trend summarises one process gauge over the steady phase.
type Trend struct {
	Target        string  `json:"target"`
	Metric        string  `json:"metric"`
	Baseline      float64 `json:"baseline"`
	Max           float64 `json:"max"`
	Final         float64 `json:"final"`
	SlopePerHour  float64 `json:"slope_per_hour"`
	SteadySamples int     `json:"steady_samples"`
}

// Capacity summarises peak reservations and headroom.
type Capacity struct {
	MaxReservedByResource map[string]float64 `json:"max_reserved_by_resource,omitempty"`
	PeakReservedMachines  float64            `json:"peak_reserved_machines"`
	PeakReserved          map[string]float64 `json:"peak_reserved"`
	AllocatableAtPeak     map[string]float64 `json:"allocatable_at_peak"`
	PeakRunningMachines   float64            `json:"peak_running_machines"`
	PeakHolds             map[string]float64 `json:"peak_holds"`
	MinFilesystemFree     map[string]float64 `json:"min_filesystem_free_bytes"`
	MinFilesystemInodes   map[string]float64 `json:"min_filesystem_free_inodes"`
	PeakHelperPids        map[string]float64 `json:"peak_helper_pids"`
	PeakHelperMemory      map[string]float64 `json:"peak_helper_memory_bytes"`
	PeakActiveSessions    map[string]float64 `json:"peak_active_sessions"`
	ArtifactBytes         map[string]float64 `json:"artifact_bytes"`
}

// Report is the full soak result.
type Report struct {
	Pass           bool               `json:"pass"`
	RunID          string             `json:"run_id"`
	Started        time.Time          `json:"started"`
	Finished       time.Time          `json:"finished"`
	SteadySeconds  float64            `json:"steady_seconds"`
	Actions        []ActionStats      `json:"actions"`
	Latencies      []LatencyStats     `json:"latencies"`
	Capacity       Capacity           `json:"capacity"`
	Trends         []Trend            `json:"trends"`
	Checks         []Check            `json:"checks"`
	Samples        map[string]int     `json:"samples_by_phase"`
	SteadyCoverage []SteadyCoverage   `json:"steady_coverage,omitempty"`
	SnapshotWaits  []SnapshotWaits    `json:"snapshot_waits,omitempty"`
	Observation    *ObservationWindow `json:"observation_window,omitempty"`
	// Streams summarises stream sessions by kind (mix.stream).
	Streams []StreamStats `json:"streams,omitempty"`
	// StateLoss is the typed canary result; nil when canaries were off.
	StateLoss *StateLossSummary `json:"state_loss,omitempty"`
	// Kernel holds one typed inventory comparison per node whose baseline or
	// final inventory the run directory holds (inventory.go).
	Kernel  []InventoryDiff  `json:"kernel_objects,omitempty"`
	Storage *StorageEvidence `json:"storage_paths,omitempty"`
	// Runs lists the run IDs a combined report covers (combine.go).
	Runs []string `json:"runs,omitempty"`
}

// BuildReport reads a run directory and evaluates it.
func BuildReport(dir string) (Report, error) {
	info, err := readRunInfo(dir)
	if err != nil {
		return Report{}, err
	}
	samples, err := ReadSamples(dir, info.Records)
	if err != nil {
		return Report{}, fmt.Errorf("samples: %w", err)
	}
	events, err := ReadEvents(dir, info.Records)
	if err != nil {
		return Report{}, fmt.Errorf("events: %w", err)
	}
	streams, err := ReadStreams(dir, info.Records)
	if err != nil {
		return Report{}, fmt.Errorf("streams: %w", err)
	}
	inv, err := readInventories(dir)
	if err != nil {
		return Report{}, fmt.Errorf("inventory: %w", err)
	}
	rep := Evaluate(info, samples, events)
	rep.Checks = append(rep.Checks, rep.recordedRunCheck(info, samples, events))
	rep.Observation = observationWindow([]recordedRun{{info: info, samples: samples, events: events, streams: streams}})
	addKernel(&rep, inv)
	addStorage(&rep, []recordedRun{{dir: dir, info: info}})
	addStreams(&rep, info, events, streams)
	rep.Pass = passOf(rep.Checks)
	return rep, nil
}

// Check each run before pooling its evidence. A peer can supply shared
// leak measurements, but cannot prove this runner finished its workload.
func (rep *Report) recordedRunCheck(info RunInfo, samples []Sample, events []Event) Check {
	c := Check{Name: "recorded_run", Target: info.RunID, Status: "fail"}
	switch {
	case info.Interrupted:
		c.Detail = "steady phase interrupted"
	case info.Started.IsZero() || info.SteadyStart.Before(info.Started) ||
		info.DrainStart.Before(info.SteadyStart) || info.Finished.Before(info.DrainStart):
		c.Detail = "missing or unordered phase timestamps"
	case info.Duration.Duration <= 0 || info.DrainStart.Sub(info.SteadyStart) < info.Duration.Duration:
		c.Detail = "missing duration or steady phase shorter than configured"
	case len(info.Targets) == 0:
		c.Detail = "missing metrics targets"
	default:
		coverage, problem := info.steadyCoverage(samples)
		rep.SteadyCoverage = append(rep.SteadyCoverage, coverage...)
		if problem != "" {
			c.Detail = problem
			return c
		}
		// All non-drain events contribute to the failure ratio. A valid
		// first event cannot excuse later successes outside this run.
		workload := false
		for _, e := range events {
			if strings.HasPrefix(e.Action, "drain_") {
				continue
			}
			if !info.duringSteady(e.Phase, e.Time) {
				c.Detail = "workload action outside steady interval"
				return c
			}
			if e.Action == "" || (e.Outcome != "failure" && (e.Outcome != "success" || e.Error != "")) {
				c.Detail = "missing workload action or invalid outcome"
				return c
			}
			workload = true
		}
		if !workload {
			c.Detail = "no completed steady workload action"
			return c
		}
		// Compare cleanup with this run's own final observations.
		// Shared leak checks can use a later tenant's final scrape.
		if c.Detail = info.drainProblem(samples, events); c.Detail == "" {
			c.Status = "pass"
		}
	}
	return c
}

func (info RunInfo) duringSteady(phase string, at time.Time) bool {
	return phase == PhaseSteady && !at.Before(info.SteadyStart) && !at.After(info.DrainStart)
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(sorted) {
		i = len(sorted) - 1
	}
	return sorted[i]
}

// series is a parsed sample key.
type series struct {
	name   string
	labels map[string]string
}

func parseKey(k string) series {
	i := strings.IndexByte(k, '{')
	if i < 0 {
		return series{name: k}
	}
	s := series{name: k[:i], labels: map[string]string{}}
	body := strings.TrimSuffix(k[i+1:], "}")
	for len(body) > 0 {
		eq := strings.Index(body, `="`)
		if eq < 0 {
			break
		}
		name := body[:eq]
		rest := body[eq+2:]
		var v strings.Builder
		j := 0
		for j < len(rest) {
			if rest[j] == '\\' && j+1 < len(rest) {
				switch rest[j+1] {
				case 'n':
					v.WriteByte('\n')
				default:
					v.WriteByte(rest[j+1])
				}
				j += 2
				continue
			}
			if rest[j] == '"' {
				break
			}
			v.WriteByte(rest[j])
			j++
		}
		s.labels[name] = v.String()
		body = strings.TrimPrefix(rest[min(j+1, len(rest)):], ",")
	}
	return s
}

func labelsKey(l map[string]string, skip string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		if k != skip {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+l[k])
	}
	return strings.Join(parts, ",")
}

type targetSamples struct {
	all                         []Sample
	lastBaseline, lastFinal     *Sample
	firstBaseline, lastObserved *Sample
}

func groupSamples(samples []Sample) (map[string]*targetSamples, map[string]int) {
	out := map[string]*targetSamples{}
	phases := map[string]int{}
	for i := range samples {
		s := &samples[i]
		t := out[s.Target]
		if t == nil {
			t = &targetSamples{}
			out[s.Target] = t
		}
		t.all = append(t.all, *s)
		phases[s.Phase]++
		if !s.OK {
			continue
		}
		switch s.Phase {
		case PhaseBaseline:
			if t.firstBaseline == nil {
				t.firstBaseline = s
			}
			t.lastBaseline = s
		case PhaseFinal:
			t.lastFinal = s
		}
		t.lastObserved = s
	}
	return out, phases
}

func sum(values map[string]float64, name string, match func(map[string]string) bool) (float64, bool) {
	var total float64
	found := false
	for k, v := range values {
		if !strings.HasPrefix(k, name) {
			continue
		}
		s := parseKey(k)
		if s.name != name || (match != nil && !match(s.labels)) {
			continue
		}
		total += v
		found = true
	}
	return total, found
}

func byLabel(values map[string]float64, name, label string) map[string]float64 {
	out := map[string]float64{}
	for k, v := range values {
		if !strings.HasPrefix(k, name) {
			continue
		}
		s := parseKey(k)
		if s.name == name {
			out[s.labels[label]] += v
		}
	}
	return out
}

// A process, helper cgroup or host restart can reset an incident counter.
// Keep observed increases even if the final value is back below baseline.
// Combine selects joint endpoints, so another run's baseline can fall inside
// this window while the first tenant is already generating load.
func checkIncidentCounter(target string, t *targetSamples, name, metric string, add func(Check)) {
	var previous float64
	var previousTime time.Time
	var seen, observed, incomplete, increased bool
	labelPrefix := metric + "{"
	for _, s := range t.all {
		if s.Time.Before(t.lastBaseline.Time) {
			continue
		}
		// A malformed final attempt can follow the last successful final.
		// Check it even when a peer supplies the endpoint.
		if s.Error == "invalid_"+name {
			add(Check{Name: name, Target: target, Status: "fail", Detail: "duplicate or nonfinite incident counter"})
			return
		}
		if !s.OK || s.Time.After(t.lastFinal.Time) {
			continue
		}
		for k := range s.Values {
			if strings.HasPrefix(k, labelPrefix) {
				seen, incomplete = true, true
				break
			}
		}
		v, ok := s.Values[metric]
		if !ok {
			incomplete = true
			continue
		}
		seen = true
		if v < 0 || math.IsInf(v, 0) || math.Trunc(v) != v {
			incomplete = true
			continue
		}
		// Combined samples are time-sorted. A tie gives no ordering
		// between tenants, so never infer an increase or reset from it.
		if observed && s.Time.Equal(previousTime) && v != previous {
			add(Check{Name: name, Target: target, Status: "fail",
				Limit: "one counter value per timestamp", Detail: "conflicting counter values at the same time"})
			return
		}
		if observed && v > previous {
			increased = true
		}
		previous, previousTime, observed = v, s.Time, true
	}
	if !seen {
		return
	}
	c := Check{Name: name, Target: target, Baseline: t.lastBaseline.Values[metric], Final: t.lastFinal.Values[metric],
		Status: statusOf(!incomplete && !increased), Limit: "no increase across successful scrapes"}
	if increased {
		c.Detail = "observed counter increase"
	} else if incomplete {
		c.Detail = "missing or invalid counter on a successful scrape"
	}
	add(c)
}

const runningGauge = `shapebox_machines{state="running"}`

func validMachineCount(n float64) bool {
	return n >= 0 && n < 1<<63 && math.Trunc(n) == n
}

// Unlike operation counts, the control plane emits all resource gauges
// even when idle. A missing value cannot establish a zero reservation.
func checkCapacityEvidence(target string, t *targetSamples, add func(Check)) {
	const timestamp = "shapebox_observability_snapshot_timestamp_seconds"
	var observed, holdsObserved bool
	// Hold series are always emitted, including idle kinds. Match exact
	// series keys so an unexpected label cannot replace a missing kind.
	holdKeys := make(map[string]string, 2*len(machines.HoldKinds))
	for _, kind := range machines.HoldKinds {
		holdKeys[`shapebox_storage_holds{kind="`+kind+`"}`] = "holds_" + kind
		holdKeys[`shapebox_storage_holds_disk_mib{kind="`+kind+`"}`] = "holds_disk_mib_" + kind
	}
	holdsValid := true
	// countStates emits a running gauge even at zero. Older recordings
	// can omit the entire family, but partial coverage loses the peak.
	var statesObserved bool
	var scrapes, snapshots, running int
	valid := true
	for _, s := range t.all {
		if !s.OK {
			switch s.Error {
			case invalidCapacity:
				observed, valid = true, false
			case invalidHolds:
				holdsObserved, holdsValid = true, false
			}
			continue
		}
		scrapes++
		count, holds := 0, 0
		for k, value := range s.Values {
			switch k {
			case timestamp:
				// Zero means the exporter has never read the database.
				observed = true
				snapshots++
				if value <= 0 {
					valid = false
				}
			case "shapebox_capacity_reserved_machines":
				count++
			case `shapebox_capacity_reserved{resource="vcpu"}`,
				`shapebox_capacity_reserved{resource="memory_mib"}`,
				`shapebox_capacity_reserved{resource="disk_mib"}`,
				`shapebox_capacity_allocatable{resource="vcpu"}`,
				`shapebox_capacity_allocatable{resource="memory_mib"}`,
				`shapebox_capacity_allocatable{resource="disk_mib"}`:
				observed = true
				count++
			default:
				if _, ok := holdKeys[k]; ok {
					holdsObserved = true
					holds++
					if value < 0 || math.IsInf(value, 0) || math.Trunc(value) != value {
						holdsValid = false
					}
					continue
				}
				if k == "shapebox_machines" || strings.HasPrefix(k, "shapebox_machines{") {
					statesObserved = true
					state := parseKey(k).labels["state"]
					if k != `shapebox_machines{state="`+state+`"}` ||
						(state != "other" && !slices.Contains(machines.MachineStates, state)) || !validMachineCount(value) {
						observed, valid = true, false
					}
					if k == runningGauge {
						running++
					}
					continue
				}
				// Reject extra label variants that sum or byLabel would pool.
				if strings.HasPrefix(k, "shapebox_capacity_") || strings.HasPrefix(k, timestamp) || strings.HasPrefix(k, "shapebox_storage_holds") {
					switch parseKey(k).name {
					case "shapebox_storage_holds", "shapebox_storage_holds_disk_mib":
						holdsObserved, holdsValid = true, false
					case "shapebox_capacity_reserved", "shapebox_capacity_allocatable", "shapebox_capacity_reserved_machines", timestamp:
						observed, valid = true, false
					}
				}
				continue
			}
			if value < 0 || math.IsInf(value, 0) || math.Trunc(value) != value {
				observed, valid = true, false
			}
		}
		valid = valid && count == 7
		holdsValid = holdsValid && holds == len(holdKeys)
	}
	if statesObserved && running != scrapes {
		observed, valid = true, false
	}
	if observed {
		valid = valid && (snapshots == 0 || snapshots == scrapes)
		add(Check{Name: "capacity_evidence", Target: target, Status: statusOf(valid),
			Limit: "machine count and all six resource gauges on every successful scrape, positive snapshot time if exported"})
	}
	if observed || holdsObserved {
		add(Check{Name: "hold_evidence", Target: target, Status: statusOf(holdsValid),
			Limit: "count and disk MiB for every storage hold kind on every successful scrape"})
		if holdsValid && t.lastBaseline != nil && t.lastFinal != nil {
			for _, key := range slices.Sorted(maps.Keys(holdKeys)) {
				b, f := t.lastBaseline.Values[key], t.lastFinal.Values[key]
				add(Check{Name: holdKeys[key], Target: target, Status: statusOf(f <= b),
					Baseline: b, Final: f, Limit: "<= baseline"})
			}
		}
	}
}

// Once a target exports inode counts, require coverage for every volume
// across the entire recording. A partial series can hide the low point.
func (c *Capacity) checkInodes(target string, t *targetSamples, add func(Check)) {
	const prefix = "shapebox_node_filesystem_"
	volumes := make(map[string]int)
	minimum := make(map[string]float64)
	var scrapes int
	observed, valid := false, true
	for _, s := range t.all {
		if s.InvalidFilesystem || s.Error == invalidFilesystem {
			add(Check{Name: "filesystem_inode_evidence", Target: target, Status: "fail", Detail: "duplicate or nonfinite filesystem reading"})
			return
		}
		if !s.OK {
			continue
		}
		scrapes++
		for key, value := range s.Values {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			gauge := parseKey(key)
			switch gauge.name {
			case prefix + "free_inodes":
				observed = true
			case prefix + "free_bytes", prefix + "readable", prefix + "size_bytes":
			default:
				continue
			}
			volume := gauge.labels["volume"]
			if _, ok := volumes[volume]; !ok {
				volumes[volume] = 0
			}
			label := `{volume=` + strconv.Quote(volume) + `}`
			if volume == "" || key != gauge.name+label {
				valid = false
				continue
			}
			if gauge.name != prefix+"free_inodes" {
				continue
			}
			free, ok := s.Values[prefix+"free_bytes"+label]
			if !ok || free < 0 || math.IsNaN(free) || math.IsInf(free, 0) || s.Values[prefix+"readable"+label] != 1 ||
				value < 0 || math.IsInf(value, 0) || math.Trunc(value) != value {
				valid = false
				continue
			}
			volumes[volume]++
			if low, ok := minimum[volume]; !ok || value < low {
				minimum[volume] = value
			}
		}
	}
	if len(volumes) == 0 {
		return
	}
	check := Check{Name: "filesystem_inode_evidence", Target: target, Status: "skipped"}
	if !observed {
		check.Detail = "free inodes unmeasured"
	} else {
		for _, count := range volumes {
			valid = valid && count == scrapes
		}
		check.Status = statusOf(valid)
		check.Limit = "one nonnegative whole free inode count per readable volume on every successful scrape"
		if valid {
			for volume, low := range minimum {
				c.MinFilesystemInodes[target+"/"+volume] = low
			}
		}
	}
	add(check)
}

// A failed node statfs removes free_bytes but retains readable=0.
// Require both gauges for every observed volume on all successful scrapes.
// Failed scrapes are handled by scrape_failure_ratio.
func checkFilesystems(target string, t *targetSamples, tolerance float64, add func(Check)) {
	const freeMetric = "shapebox_node_filesystem_free_bytes"
	const readableMetric = "shapebox_node_filesystem_readable"
	valid := make(map[string]int)
	scrapes := 0
	for _, sample := range t.all {
		if !sample.OK {
			continue
		}
		scrapes++
		free := byLabel(sample.Values, freeMetric, "volume")
		readable := byLabel(sample.Values, readableMetric, "volume")
		// Record even a volume that never returned a usable value.
		for volume := range readable {
			if _, ok := free[volume]; !ok {
				free[volume] = -1
			}
		}
		for volume, value := range free {
			if volume != "" && readable[volume] == 1 && value >= 0 && !math.IsInf(value, 0) {
				valid[volume]++
			} else {
				valid[volume] = 0
			}
		}
	}
	base := byLabel(t.lastBaseline.Values, freeMetric, "volume")
	final := byLabel(t.lastFinal.Values, freeMetric, "volume")
	for _, volume := range slices.Sorted(maps.Keys(valid)) {
		c := Check{Name: "disk_free_" + volume, Target: target, Status: "fail"}
		if valid[volume] != scrapes {
			// A later tenant can settle shared disk usage, but cannot supply
			// an earlier tenant's missing observations to the load ladder.
			c.Name = "filesystem_evidence_" + volume
			c.Detail = "missing or unreadable filesystem measurement on a successful scrape"
		} else {
			c.Baseline, c.Final = base[volume], final[volume]
			c.Status = statusOf(c.Final >= c.Baseline-tolerance)
			c.Limit = ">= baseline - " + strconv.FormatFloat(tolerance, 'g', -1, 64)
		}
		add(c)
	}
}

// Evaluate computes the report from recorded data.
func Evaluate(info RunInfo, samples []Sample, events []Event) Report {
	targets, phases := groupSamples(samples)
	rep := evaluate(info, targets, phases, events)
	rep.addWorkloadChecks(info, events)
	rep.Pass = passOf(rep.Checks)
	return rep
}

// Workload evidence belongs to the individual runner even when control
// plane metrics are pooled across tenants.
func (rep *Report) addWorkloadChecks(info RunInfo, events []Event) {
	if info.SessionWorkers != 0 {
		rep.Checks = append(rep.Checks, runGuestSessions(info, events))
	}
	if info.SnapshotBudget != 0 {
		// Count refusals and uncertain outcomes too. Only a stop that
		// failed before the capture request returns its reserved slot.
		attempts := 0
		for _, e := range events {
			if e.Action == "snapshot_create" {
				attempts++
			}
		}
		rep.Checks = append(rep.Checks, Check{Name: "run_snapshot_budget", Target: info.RunID,
			Status: statusOf(attempts == info.SnapshotAttempts && attempts <= int(info.SnapshotBudget)),
			Final:  float64(attempts), Limit: fmt.Sprintf("matches %d attempts and at most %d", info.SnapshotAttempts, info.SnapshotBudget)})
	}
	if info.Mix.Snapshot > 0 || info.Mix.SnapshotRestore > 0 {
		rep.SnapshotWaits = append(rep.SnapshotWaits, snapshotWaits(info, events))
	}
	if info.Mix.SnapshotRestore > 0 {
		rep.Checks = append(rep.Checks, runSnapshotRestoreCheck(info, events))
	}
	if info.Mix.PublicationRestore > 0 {
		rep.Checks = append(rep.Checks, runPublicationCheck(info, events))
	}
	if info.StateCanary {
		rep.Checks = append(rep.Checks, runCanaryCheck(info, events))
	}
	if info.Mix.StoragePressure > 0 {
		rep.Checks = append(rep.Checks, runPressureCheck(info, events))
	}
	if info.Mix.CheckpointCycle > 0 {
		rep.Checks = append(rep.Checks, runCheckpointCheck(info, events))
	}
}

// Session workers have negative IDs. An ordinary exec or a successful
// browser stream cannot establish that the guest session loop made progress.
func runGuestSessions(info RunInfo, events []Event) Check {
	n := 0
	for _, e := range events {
		if e.Action == "session" && e.Outcome == "success" && e.Error == "" &&
			info.duringSteady(e.Phase, e.Time) && info.SessionWorkers > 0 && e.Worker < 0 && e.Worker >= -info.SessionWorkers &&
			validMachineLabel(e.Machine) && e.Step == "" && e.Operation == "" && e.ClientWindow == nil && e.Seconds >= 0 {
			n++
		}
	}
	return Check{Name: "run_guest_sessions", Target: info.RunID, Status: statusOf(n > 0), Final: float64(n), Limit: "> 0 successful steady guest sessions when session_workers > 0"}
}

// Runner.exec records a successful guest command only on exit zero. The
// event log can interleave worker completions. Include both edges of the
// run when measuring time without a successful command.
func runPressureCheck(info RunInfo, events []Event) Check {
	var times []time.Time
	for _, e := range events {
		if e.Action == "storage_pressure" && e.Outcome == "success" && e.Error == "" &&
			info.duringSteady(e.Phase, e.Time) && e.Worker > 0 && e.Worker <= info.Workers &&
			validMachineLabel(e.Machine) && e.Step == "" && e.Operation == "" {
			times = append(times, e.Time)
		}
	}
	slices.SortFunc(times, time.Time.Compare)
	last, longest := info.SteadyStart, time.Duration(0)
	for _, at := range times {
		longest = max(longest, at.Sub(last))
		last = at
	}
	longest = max(longest, info.DrainStart.Sub(last))
	n := len(times)
	detail := fmt.Sprintf("longest gap between successes including steady boundaries %s", longest)
	if n > 0 && info.PressureSizeCheck {
		detail += ", each success checked a 268435456-byte guest file"
	}
	return Check{Detail: detail, Name: "run_storage_pressure", Target: info.RunID, Status: statusOf(n > 0),
		Final: float64(n), Limit: "> 0 successful steady storage pressure commands when mix.storage_pressure > 0"}
}

func validMachineLabel(label string) bool {
	ordinal, err := strconv.Atoi(strings.TrimPrefix(label, "m"))
	return err == nil && ordinal > 0 && label == fmt.Sprintf("m%05d", ordinal)
}

// Keep the full state-loss history, but credit a successful verification
// only to the runner whose steady workload produced it.
func runCanaryCheck(info RunInfo, events []Event) Check {
	n := 0
	for _, e := range events {
		if e.Action != ActionCanaryVerify || e.Outcome != "success" || e.Error != "" ||
			e.Machine == "" || !info.duringSteady(e.Phase, e.Time) {
			continue
		}
		if !validMachineLabel(e.Machine) {
			continue
		}
		switch e.Step {
		case "stop_start", "checkpoint_cycle", "snapshot_restore":
			n++
		}
	}
	return Check{Name: "run_canary_verifications", Target: info.RunID, Status: statusOf(n > 0),
		Final: float64(n), Limit: "> 0 successful steady lifecycle verifications when state_canary configured"}
}

// A missing sparse gauge counts as zero. Equal-time endpoint samples
// must agree on every live series, regardless of tenant ordering.
func liveEndpointCounts(s *Sample) (map[string]float64, bool) {
	counts := make(map[string]float64)
	for k, v := range s.Values {
		name, _, _ := strings.Cut(k, "{")
		switch name {
		case "shapebox_operations":
			status := parseKey(k).labels["status"]
			if status != "running" && status != "pending" {
				continue
			}
		case "shapebox_sessions_active", "shapebox_http_streams_active", "shapebox_node_helper_cgroup_pids":
		default:
			continue
		}
		if v < 0 || math.Trunc(v) != v || math.IsInf(v, 0) {
			return nil, false
		}
		if v != 0 {
			counts[k] = v
		}
	}
	return counts, true
}

func consistentLiveEndpoints(t *targetSamples) bool {
	for _, end := range []*Sample{t.lastBaseline, t.lastFinal} {
		counts, ok := liveEndpointCounts(end)
		if !ok {
			return false
		}
		for i := range t.all {
			other := &t.all[i]
			if other == end || !other.OK || other.Phase != end.Phase || !other.Time.Equal(end.Time) {
				continue
			}
			got, ok := liveEndpointCounts(other)
			if !ok || !maps.Equal(got, counts) {
				return false
			}
		}
	}
	return true
}

// evaluate judges grouped samples. Leak checks compare each target's
// lastBaseline with its lastFinal; Combine chooses those across runs.
func evaluate(info RunInfo, targets map[string]*targetSamples, phases map[string]int, events []Event) Report {
	tol := info.Tolerances
	rep := Report{RunID: info.RunID, Started: info.Started, Finished: info.Finished}
	if !info.SteadyStart.IsZero() && !info.DrainStart.IsZero() {
		rep.SteadySeconds = info.DrainStart.Sub(info.SteadyStart).Seconds()
	}
	rep.Actions = actionStats(events)
	rep.Samples = phases
	names := make([]string, 0, len(targets))
	for n := range targets {
		names = append(names, n)
	}
	sort.Strings(names)
	rep.Capacity = capacity(names, targets)
	for _, n := range names {
		rows, ok := latencies(n, targets[n])
		if !ok {
			rep.Checks = append(rep.Checks, Check{Name: "latency_evidence", Target: n, Status: "fail", Detail: "inconsistent retained histogram endpoints"})
		} else {
			rep.Latencies = append(rep.Latencies, rows...)
		}
		rep.Trends = append(rep.Trends, trends(n, targets[n], info)...)
	}
	add := func(c Check) { rep.Checks = append(rep.Checks, c) }

	// Run-level checks.
	var actions, failures int
	for _, a := range rep.Actions {
		if strings.HasPrefix(a.Action, "drain_") {
			continue
		}
		actions += a.Count
		failures += a.Failures
	}
	ratio := 0.0
	if actions > 0 {
		ratio = float64(failures) / float64(actions)
	}
	add(ratioCheck("action_failure_ratio", "", ratio, tol.ActionFailure, actions > 0, "no workload actions completed"))
	add(Check{Name: "drain_complete", Status: statusOf(info.DrainRemaining == 0), Final: float64(info.DrainRemaining), Limit: "0 harness machines/snapshots left"})
	if info.Interrupted {
		add(Check{Name: "run_complete", Status: "fail", Detail: "steady phase interrupted before duration elapsed"})
	}
	if info.PreserveOnFailure {
		c := Check{Name: "preserved_on_failure", Status: "pass", Detail: "no action failed; nothing kept"}
		if info.PreservedFailure {
			c.Status, c.Final = "fail", float64(len(info.Preserved))
			c.Detail = "first failure ended the run; kept for recovery: " + strings.Join(info.Preserved, ", ") + " (see " + PreservedFile + ")"
			if len(info.Preserved) == 0 {
				c.Detail = "first failure ended the run; it involved no machine (see " + PreservedFile + ")"
			}
		}
		add(c)
	}
	add(stateLossCheck(info, events, &rep))
	add(Check{Name: "phases_recorded", Status: statusOf(phases[PhaseBaseline] > 0 && phases[PhaseSteady] > 0 && phases[PhaseFinal] > 0), Detail: fmt.Sprintf("baseline=%d steady=%d final=%d", phases[PhaseBaseline], phases[PhaseSteady], phases[PhaseFinal])})

	accounting := false
	for _, n := range names {
		t := targets[n]
		failed := 0
		for _, s := range t.all {
			if !s.OK {
				failed++
			}
		}
		checkCapacityEvidence(n, t, add)
		rep.Capacity.checkInodes(n, t, add)
		helper := helperPIDCheck(n, t)
		if helper != nil {
			add(*helper)
		}
		proc := processEvidence(n, t)
		add(proc)
		add(ratioCheck("scrape_failure_ratio", n, float64(failed)/float64(len(t.all)), tol.ScrapeFailure, true, ""))
		if t.lastBaseline == nil || t.lastFinal == nil {
			// Without both samples no leak can be ruled out for this target.
			add(Check{Name: "leak_checks", Target: n, Status: "fail", Detail: "no successful baseline or final sample"})
			continue
		}
		if !consistentLiveEndpoints(t) {
			add(Check{Name: "leak_checks", Target: n, Status: "fail", Detail: "invalid or conflicting active counts at a leak endpoint"})
		}
		base, final := t.lastBaseline.Values, t.lastFinal.Values
		notAbove := func(name, metric string, match func(map[string]string) bool, slack float64) {
			// A series absent from one sample is zero there: labelled
			// gauges drop series whose count is zero, so an idle baseline
			// has no pending/running operation series. Only a series absent
			// from both samples is not exported by this target. A missing
			// final sample already failed leak_checks above.
			b, okB := sum(base, metric, match)
			f, okF := sum(final, metric, match)
			if !okB && !okF {
				return
			}
			add(Check{Name: name, Target: n, Status: statusOf(f <= b+slack), Baseline: b, Final: f, Limit: "<= baseline + " + strconv.FormatFloat(slack, 'g', -1, 64)})
		}
		// Control-plane accounting (present only on the CP target).
		if _, okB := sum(base, "shapebox_capacity_reserved_machines", nil); okB {
			if _, okF := sum(final, "shapebox_capacity_reserved_machines", nil); okF {
				accounting = true
			}
		}
		notAbove("reserved_machines", "shapebox_capacity_reserved_machines", nil, 0)
		for _, r := range []string{"vcpu", "memory_mib", "disk_mib"} {
			r := r
			notAbove("reserved_"+r, "shapebox_capacity_reserved", func(l map[string]string) bool { return l["resource"] == r }, 0)
		}
		notAbove("active_operations", "shapebox_operations", func(l map[string]string) bool { return l["status"] == "pending" || l["status"] == "running" }, 0)
		notAbove("active_sessions", "shapebox_sessions_active", nil, 0)
		notAbove("open_streams", "shapebox_http_streams_active", nil, 0)
		for _, counter := range incidentCounters {
			checkIncidentCounter(n, t, counter.name, counter.metric, add)
		}
		if proc.Status == "pass" {
			notAbove("open_fds", processFDs, nil, tol.OpenFDs)
			notAbove("goroutines", processGoroutines, nil, tol.Goroutines)
			add(ratioCheck("resident_growth_ratio", n, final[processRSS]/base[processRSS]-1, tol.ResidentGrowth, true, ""))
			f := final[processPause]
			add(Check{Name: "gc_pause_p99", Target: n, Status: statusOf(f <= tol.GCPauseP99Second), Final: f, Limit: "<= " + strconv.FormatFloat(tol.GCPauseP99Second, 'g', -1, 64) + "s"})
		}
		// Node leaks.
		if helper != nil && helper.Status == "pass" {
			notAbove("helper_processes", helperPIDs, nil, tol.HelperPids)
		}
		checkFilesystems(n, t, tol.DiskFreeBytes, add)
	}
	// Reservation and hold leak checks exist only for a target exporting the
	// control-plane aggregates; a run without one cannot pass silently.
	add(Check{Name: "control_plane_accounting", Status: statusOf(accounting), Limit: "a target exports shapebox_capacity_reserved_machines at baseline and final"})
	rep.Pass = passOf(rep.Checks)
	return rep
}

func passOf(checks []Check) bool {
	for _, c := range checks {
		if c.Status == "fail" {
			return false
		}
	}
	return true
}

// stateLossCheck judges the canary events. It is skipped when canaries were
// off and fails on any typed mismatch, or when no verification completed.
func stateLossCheck(info RunInfo, events []Event, rep *Report) Check {
	if !info.StateCanary {
		return Check{Name: "state_loss", Status: "skipped", Detail: "state_canary not configured; state loss not checked"}
	}
	s := stateLossOf(events)
	rep.StateLoss = &s
	lost := len(s.Losses)
	c := Check{Name: "state_loss", Status: statusOf(lost == 0 && s.Verified > 0), Final: float64(lost), Limit: "0 marker mismatches, at least 1 verification"}
	var kinds []string
	for _, k := range StateLossKinds {
		if n := s.ByKind[k]; n > 0 {
			kinds = append(kinds, fmt.Sprintf("%s=%d", k, n))
		}
	}
	c.Detail = fmt.Sprintf("verified=%d lost=%d unverified=%d planted=%d plant_failures=%d rotated=%d rotate_failures=%d", s.Verified, lost, s.Unverified, s.Planted, s.PlantFailures, s.Rotated, s.RotateFailures)
	if len(kinds) > 0 {
		c.Detail += "; " + strings.Join(kinds, " ")
	}
	if lost == 0 && s.Verified == 0 {
		c.Detail += "; no verification completed"
	}
	return c
}

func statusOf(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func ratioCheck(name, target string, v, limit float64, have bool, why string) Check {
	if !have {
		return Check{Name: name, Target: target, Status: "fail", Detail: why}
	}
	return Check{Name: name, Target: target, Status: statusOf(v <= limit), Final: v, Limit: "<= " + strconv.FormatFloat(limit, 'g', -1, 64)}
}

func actionStats(events []Event) []ActionStats {
	byAction := map[string][]Event{}
	for _, e := range events {
		byAction[e.Action] = append(byAction[e.Action], e)
	}
	var out []ActionStats
	for action, evs := range byAction {
		st := ActionStats{Action: action, Count: len(evs)}
		var ok []float64
		for _, e := range evs {
			if e.Outcome == "success" {
				ok = append(ok, e.Seconds)
				continue
			}
			st.Failures++
			if st.Errors == nil {
				st.Errors = map[string]int{}
			}
			st.Errors[firstNonEmpty(e.Error, "unknown")]++
		}
		sort.Float64s(ok)
		st.P50, st.P90, st.P99 = quantile(ok, 0.5), quantile(ok, 0.9), quantile(ok, 0.99)
		if len(ok) > 0 {
			st.Max = ok[len(ok)-1]
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// latencies computes per-series histogram quantiles from the bucket delta
// between the first baseline sample and the last successful sample.
func latencies(target string, t *targetSamples) ([]LatencyStats, bool) {
	if t.firstBaseline == nil || t.lastObserved == nil || t.firstBaseline == t.lastObserved {
		return nil, true
	}
	base, end := t.firstBaseline.Values, t.lastObserved.Values
	// Bucket retention is configurable. Count and sum alone do not imply
	// that the operator requested quantiles for a family.
	type histogram struct {
		family string
		labels map[string]string
		keys   map[float64]string
	}
	hists := map[string]*histogram{}
	for _, values := range []map[string]float64{base, end} {
		for key := range values {
			name, _, _ := strings.Cut(key, "{")
			family, keep := strings.CutSuffix(name, "_bucket")
			if !keep {
				continue
			}
			labels := parseKey(key).labels
			le := labels["le"]
			b, err := strconv.ParseFloat(le, 64)
			if err != nil || b < 0 || math.IsNaN(b) || (math.IsInf(b, 1) && le != "+Inf") || metrics.SeriesKey(name, labels) != key {
				return nil, false
			}
			delete(labels, "le")
			id := metrics.SeriesKey(family, labels)
			h := hists[id]
			if h == nil {
				h = &histogram{family, labels, map[float64]string{}}
				hists[id] = h
			}
			if prior, ok := h.keys[b]; ok && prior != key {
				return nil, false
			}
			h.keys[b] = key
		}
	}
	var out []LatencyStats
	for _, h := range hists {
		countKey, sumKey := metrics.SeriesKey(h.family+"_count", h.labels), metrics.SeriesKey(h.family+"_sum", h.labels)
		start, seen := base[countKey]
		initial, haveSum := base[sumKey]
		total, haveCount := end[countKey]
		sum, ok := end[sumKey]
		if !ok || !haveCount || seen != haveSum || initial < 0 || sum < initial || math.IsNaN(sum-initial) || math.IsInf(sum, 0) || len(h.keys) < 2 || h.keys[math.Inf(1)] == "" {
			return nil, false
		}
		bounds := make([]float64, 0, len(h.keys))
		for b := range h.keys {
			bounds = append(bounds, b)
		}
		sort.Float64s(bounds)
		var previous, added, left, lower, upper float64
		deltas := make(map[float64]float64, len(bounds))
		for _, b := range bounds {
			key := h.keys[b]
			v, present := base[key]
			w, exists := end[key]
			if present != seen || !exists || v < previous || w-v < added || math.Trunc(v) != v || math.Trunc(w) != w || w >= 1<<53 {
				return nil, false
			}
			// Bucket differences give the new observations in (left,b].
			observations := w - v - added
			if observations > 0 {
				lower += observations * left
				upper += observations * b
			}
			left = b
			previous, added = v, w-v
			deltas[b] = added
		}
		if previous != start || previous+added != total {
			return nil, false
		}
		if added == 0 {
			if sum != initial {
				return nil, false
			}
			continue
		}
		// The cumulative sum can round once per observation. Allow
		// rounding of the weighted bounds too, as in capacity-latency.
		tolerance := (sum - math.Nextafter(sum, 0)) * (added + 2*float64(len(bounds)))
		if sum-initial+tolerance < lower || sum-initial-tolerance > upper {
			return nil, false
		}
		q := func(percent int64) (float64, bool) {
			want := float64((percent*int64(added) + 99) / 100)
			for _, b := range bounds {
				if deltas[b] >= want {
					if math.IsInf(b, 1) && len(bounds) > 1 {
						return bounds[len(bounds)-2], true
					}
					return b, false
				}
			}
			return bounds[len(bounds)-1], false
		}
		row := LatencyStats{Target: target, Family: h.family, Labels: h.labels, Count: added, Mean: (sum - initial) / added}
		row.P50, row.P50Overflow = q(50)
		row.P90, row.P90Overflow = q(90)
		row.P99, row.P99Overflow = q(99)
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return labelsKey(out[i].Labels, "") < labelsKey(out[j].Labels, "")
	})
	return out, true
}

var trendMetrics = []string{"shapebox_process_resident_memory_bytes", "shapebox_go_heap_objects_bytes", "shapebox_go_goroutines", "shapebox_process_open_fds", "shapebox_node_helper_cgroup_pids", "shapebox_node_helper_cgroup_memory_bytes"}

func trends(target string, t *targetSamples, info RunInfo) []Trend {
	var out []Trend
	for _, metric := range trendMetrics {
		tr := Trend{Target: target, Metric: metric}
		var xs, ys []float64
		seen := false
		for _, s := range t.all {
			if !s.OK {
				continue
			}
			v, ok := s.Values[metric]
			if !ok {
				continue
			}
			if !seen {
				tr.Max = v
			}
			seen = true
			if s.Phase == PhaseBaseline {
				tr.Baseline = v
			}
			tr.Max = math.Max(tr.Max, v)
			tr.Final = v
			if s.Phase == PhaseSteady {
				xs = append(xs, s.Time.Sub(info.Started).Hours())
				ys = append(ys, v)
			}
		}
		if !seen {
			continue
		}
		tr.SteadySamples = len(xs)
		tr.SlopePerHour = slope(xs, ys)
		out = append(out, tr)
	}
	return out
}

// slope is the least-squares slope of ys over xs (0 when undefined).
func slope(xs, ys []float64) float64 {
	n := float64(len(xs))
	if n < 2 {
		return 0
	}
	var sx, sy, sxx, sxy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
		sxx += xs[i] * xs[i]
		sxy += xs[i] * ys[i]
	}
	d := n*sxx - sx*sx
	if d == 0 {
		return 0
	}
	return (n*sxy - sx*sy) / d
}

func capacity(names []string, targets map[string]*targetSamples) Capacity {
	c := Capacity{MaxReservedByResource: map[string]float64{}, PeakReserved: map[string]float64{}, AllocatableAtPeak: map[string]float64{}, PeakHolds: map[string]float64{}, MinFilesystemFree: map[string]float64{}, MinFilesystemInodes: map[string]float64{}, PeakHelperPids: map[string]float64{}, PeakHelperMemory: map[string]float64{}, PeakActiveSessions: map[string]float64{}, ArtifactBytes: map[string]float64{}}
	for _, n := range names {
		t := targets[n]
		for _, s := range t.all {
			if !s.OK {
				continue
			}
			v := s.Values
			// Ties in machine count may have different disk and compute holds.
			// These maxima may come from different observations.
			for k, x := range byLabel(v, "shapebox_capacity_reserved", "resource") {
				c.MaxReservedByResource[k] = math.Max(c.MaxReservedByResource[k], x)
			}
			if m, ok := sum(v, "shapebox_capacity_reserved_machines", nil); ok && m >= c.PeakReservedMachines {
				c.PeakReservedMachines = m
				// Keep both maps from the same observation, even if incomplete.
				c.PeakReserved = byLabel(v, "shapebox_capacity_reserved", "resource")
				c.AllocatableAtPeak = byLabel(v, "shapebox_capacity_allocatable", "resource")
			}
			if m, ok := v[runningGauge]; ok && validMachineCount(m) {
				c.PeakRunningMachines = math.Max(c.PeakRunningMachines, m)
			}
			for k, x := range byLabel(v, "shapebox_storage_holds", "kind") {
				c.PeakHolds[k] = math.Max(c.PeakHolds[k], x)
			}
			for k, x := range byLabel(v, "shapebox_sessions_active", "kind") {
				c.PeakActiveSessions[k] = math.Max(c.PeakActiveSessions[k], x)
			}
			for vol, x := range byLabel(v, "shapebox_node_filesystem_free_bytes", "volume") {
				key := n + "/" + vol
				if cur, ok := c.MinFilesystemFree[key]; !ok || x < cur {
					c.MinFilesystemFree[key] = x
				}
			}
			if x, ok := v["shapebox_node_helper_cgroup_pids"]; ok {
				c.PeakHelperPids[n] = math.Max(c.PeakHelperPids[n], x)
			}
			if x, ok := v["shapebox_node_helper_cgroup_memory_bytes"]; ok {
				c.PeakHelperMemory[n] = math.Max(c.PeakHelperMemory[n], x)
			}
		}
		if t.firstBaseline != nil && t.lastObserved != nil {
			end := byLabel(t.lastObserved.Values, "shapebox_node_artifact_bytes_total", "kind")
			start := byLabel(t.firstBaseline.Values, "shapebox_node_artifact_bytes_total", "kind")
			for k, x := range end {
				c.ArtifactBytes[n+"/"+k] = x - start[k]
			}
		}
	}
	return c
}

// WriteReport writes report.json and report.md into dir.
func WriteReport(dir string, r Report) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, ReportJSON), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ReportMD), []byte(Markdown(r)), 0o600)
}

func f3(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }

// Markdown renders a human report. It contains no platform identifiers.
func Markdown(r Report) string {
	var b strings.Builder
	verdict := "FAIL"
	if r.Pass {
		verdict = "PASS"
	}
	fmt.Fprintf(&b, "# Soak report %s: %s\n\n", r.RunID, verdict)
	if len(r.Runs) > 0 {
		fmt.Fprintf(&b, "Combined runs: %s\n\n", strings.Join(r.Runs, ", "))
	}
	fmt.Fprintf(&b, "- Started: %s\n- Finished: %s\n- Steady phase: %.0fs\n- Samples by phase: %v\n\n", r.Started.Format(time.RFC3339), r.Finished.Format(time.RFC3339), r.SteadySeconds, r.Samples)
	b.WriteString("## Checks\n\n| Check | Target | Status | Baseline | Final | Limit | Detail |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", c.Name, c.Target, strings.ToUpper(c.Status), f3(c.Baseline), f3(c.Final), c.Limit, c.Detail)
	}
	if o := r.Observation; o != nil {
		fmt.Fprintf(&b, "\n## Shared workload observation window\n\n%s to %s (%s). ", o.Start.Format(time.RFC3339Nano), o.End.Format(time.RFC3339Nano), o.Shared)
		if o.MaxGap == 0 {
			b.WriteString("72-hour coverage was not requested.\n")
		} else {
			fmt.Fprintf(&b, "72-hour coverage requested with a maximum gap of %s.\n", o.MaxGap)
		}
		fmt.Fprintf(&b, "\nLongest shared-window gap across all runs and targets is %s.\n", o.Longest)
		browserCoverageMarkdown(&b, o.Browser)
		checkpointCoverageMarkdown(&b, o.Checkpoints)
	}
	if len(r.SnapshotWaits) > 0 {
		b.WriteString("\n## Client snapshot waits after admission\n\nOverlap counts time with at least two waits. These intervals cannot establish concurrent disk copies.\n\n| Scope | Run | Successful waits | Peak waits | Peak during pressure command | Overlap | Overlap during pressure | Max local clock difference | Evidence |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		writeWaits := func(scope string, waits []SnapshotWaits) {
			for _, w := range waits {
				fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %s | %s | %s | %s |\n", scope, w.RunID, w.Waits, w.Peak, w.DuringPressure, w.Overlap, w.OverlapDuringPressure, w.MaxLocalClockDifference, w.Status)
			}
		}
		writeWaits("Full steady", r.SnapshotWaits)
		if r.Observation != nil {
			writeWaits("Shared window", r.Observation.SnapshotWaits)
		}
	}
	if len(r.SteadyCoverage) > 0 {
		b.WriteString("\n## Steady scrape coverage\n\n| Run | Target | Successful nonempty scrapes | Longest gap | From | To |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, c := range r.SteadyCoverage {
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s |\n", c.RunID, c.Target, c.Samples, c.Longest, c.From.Format(time.RFC3339Nano), c.To.Format(time.RFC3339Nano))
		}
	}
	b.WriteString("\n## Client-observed actions\n\n| Action | Count | Failures | p50 s | p90 s | p99 s | max s | Errors |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, a := range r.Actions {
		latency := func(seconds float64) string {
			if a.Count == a.Failures {
				return "—"
			}
			if seconds > 0 && seconds < 0.001 {
				return "<0.001"
			}
			return f3(seconds)
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %v |\n", a.Action, a.Count, a.Failures, latency(a.P50), latency(a.P90), latency(a.P99), latency(a.Max), a.Errors)
	}
	b.WriteString("\n## Server-side latency (bucket upper bounds, > marks overflow)\n\n| Target | Family | Labels | Count | Mean s | p50 s | p90 s | p99 s |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	bound := func(v float64, overflow bool) string {
		if overflow {
			return ">" + f3(v)
		}
		return f3(v)
	}
	for _, l := range r.Latencies {
		fmt.Fprintf(&b, "| %s | %s | %s | %.0f | %s | %s | %s | %s |\n", l.Target, l.Family, labelsKey(l.Labels, ""), l.Count, f3(l.Mean), bound(l.P50, l.P50Overflow), bound(l.P90, l.P90Overflow), bound(l.P99, l.P99Overflow))
	}
	streamMarkdown(&b, r)
	c := r.Capacity
	fmt.Fprintf(&b, "\n## Capacity\n\n- Peak reserved machines: %.0f\n- Reserved at peak machine count: %v (allocatable at peak: %v)\n- Independent reservation maxima: %v\n- Peak running machines: %.0f\n- Peak holds: %v\n- Peak active sessions: %v\n- Minimum filesystem free bytes: %v\n- Peak helper cgroup pids: %v\n- Peak helper cgroup memory bytes: %v\n- Artifact bytes produced: %v\n", c.PeakReservedMachines, c.PeakReserved, c.AllocatableAtPeak, c.MaxReservedByResource, c.PeakRunningMachines, c.PeakHolds, c.PeakActiveSessions, c.MinFilesystemFree, c.PeakHelperPids, c.PeakHelperMemory, c.ArtifactBytes)
	fmt.Fprintf(&b, "- Minimum filesystem free inodes: %v\n", c.MinFilesystemInodes)
	b.WriteString("\n## Process trends (steady phase)\n\n| Target | Metric | Baseline | Max | Final | Slope/hour | Samples |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, t := range r.Trends {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d |\n", t.Target, t.Metric, f3(t.Baseline), f3(t.Max), f3(t.Final), f3(t.SlopePerHour), t.SteadySamples)
	}
	if sl := r.StateLoss; sl != nil {
		fmt.Fprintf(&b, "\n## State-loss canaries\n\n- Verified: %d\n- Lost: %d\n- Unverified: %d\n- Planted: %d (failed: %d)\n- Rotated: %d (failed: %d)\n", sl.Verified, len(sl.Losses), sl.Unverified, sl.Planted, sl.PlantFailures, sl.Rotated, sl.RotateFailures)
		if len(sl.Losses) > 0 {
			b.WriteString("\n| Time | Machine | After | Kind |\n| --- | --- | --- | --- |\n")
			for _, l := range sl.Losses {
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", l.Time.Format(time.RFC3339), l.Machine, l.Step, l.Kind)
			}
		}
	}
	if len(r.Kernel) > 0 {
		// Object names can carry platform identifiers; they are in
		// report.json only.
		b.WriteString("\n## Kernel objects (node inventories)\n\nObject names are in report.json.\n\n| Node | Status | Kind | Baseline | Final | Only in final | Only in baseline |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, d := range r.Kernel {
			if d.Status == InventoryIncomplete {
				fmt.Fprintf(&b, "| %s | %s | | | | | |\n", d.Node, d.Status)
				continue
			}
			for _, k := range ObjectKinds {
				fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d |\n", d.Node, d.Status, k, d.Baseline[k], d.Final[k], len(d.Leaked[k]), len(d.Released[k]))
			}
		}
	}
	return b.String()
}
