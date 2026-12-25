package hostruntime

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Launch stage metrics (OPS-10). The helper times the host-observed stages of
// every persistent runtime launch: a fresh start and a checkpoint restore
// share one boot sequence (startPersistentSessionGuardedBoot). Only the
// stage name, the path and the outcome are recorded, all from closed sets;
// no machine, operation or project identifier is kept. The guest itself is
// unchanged: "guest_ready" is the host waiting for the guest agent's ready
// reply over vsock, not a guest-side measurement.

// LaunchPaths are the closed launch path labels.
var LaunchPaths = [2]string{"start", "resume"}

// LaunchStages are the closed stage labels, in launch order. They are the
// boot stages CheckpointResumeFailure already names (resumeDiagnosticStages).
var LaunchStages = [16]string{
	"runtime_cgroup", "runtime_workspace", "runtime_artifacts", "runtime_network", "runtime_preparation", "runtime_spawn", "runtime_api", "runtime_launch_receipt",
	"snapshot_load", "guest_ready", "clock_sync", "guest_identity", "network_rebind", "block_probe", "network_probe", "runtime_inspect",
}

// LaunchOutcomes are the closed outcome labels of a whole launch.
var LaunchOutcomes = [3]string{"success", "failure", "canceled"}

// LaunchStageBuckets are the finite upper bounds, in seconds, of the stage
// duration histograms. The node agent re-exports the counts with exactly
// these bounds.
var LaunchStageBuckets = [12]float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 45, 90}

// LaunchStageMetric is one (path, stage) histogram. Buckets[i] counts the
// completed stages whose duration was at most LaunchStageBuckets[i] and above
// the previous bound (not cumulative); Overflow counts the rest.
type LaunchStageMetric struct {
	Buckets     [12]uint64 `json:"buckets"`
	Overflow    uint64     `json:"overflow"`
	Nanoseconds uint64     `json:"nanoseconds"`
	// Failures counts launches that failed (not canceled) in this stage.
	Failures uint64 `json:"failures"`
}

// LaunchStageSnapshot is a copy of the helper's cumulative launch counts
// since the helper process started.
type LaunchStageSnapshot struct {
	Stages   [2][16]LaunchStageMetric `json:"stages"`
	Launches [2][3]uint64             `json:"launches"`
}

// LaunchStageMetrics accumulates launch stage timings. The zero value is
// ready to use and safe for concurrent launches.
type LaunchStageMetrics struct {
	mu   sync.Mutex
	snap LaunchStageSnapshot
}

// Snapshot returns a copy of the cumulative counts.
func (m *LaunchStageMetrics) Snapshot() LaunchStageSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

// DefaultLaunchStageMetrics is the helper process's collector.
var DefaultLaunchStageMetrics = &LaunchStageMetrics{}

func launchStageIndex(stage string) int {
	for i, s := range LaunchStages {
		if s == stage {
			return i
		}
	}
	return -1
}

// Only helper-local failure diagnostics use these categories. Keep them
// separate from exported launch stages and checkpoint failure codes.
type artifactStep uint8

const (
	artifactSetup artifactStep = iota
	artifactCopy
	artifactClone
	artifactRootVerify
	artifactDataVerify
	artifactSync
	artifactStepCount
)

var artifactStepNames = [artifactStepCount]string{"setup", "copy", "clone", "root_verify", "data_verify", "sync"}

// Items are fixed roles, never caller-supplied paths or names. Zero values
// describe the initial workspace setup before the first copy.
type artifactItem uint8

const (
	itemWorkspace artifactItem = iota
	itemFirecracker
	itemJailer
	itemKernel
	itemInitrd
	itemRoot
	itemData
	itemDirectories
	itemCount
)

var artifactItemNames = [itemCount]string{"workspace", "firecracker", "jailer", "kernel", "initrd", "root", "data", "directories"}

type artifactInterval struct {
	step     artifactStep
	item     artifactItem
	duration time.Duration
}

// launchStageTimer times one launch. A nil timer does nothing.
type launchStageTimer struct {
	m                *LaunchStageMetrics
	path             int
	stage            int
	at               time.Time
	now              func() time.Time
	done             bool
	artifactFailedAt time.Time
	artifactBudgetMS int64
	artifactPart     artifactStep
	item             artifactItem
	activeDuration   time.Duration
	longest          artifactInterval
	artifactSince    time.Time
	artifactTime     [artifactStepCount]time.Duration
	logger           *slog.Logger
}

func (m *LaunchStageMetrics) begin(restore bool, now func() time.Time) *launchStageTimer {
	if m == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	t := &launchStageTimer{m: m, stage: -1, now: now, logger: slog.Default()}
	if restore {
		t.path = 1
	}
	return t
}

// enter ends the current stage, recording its duration, and starts stage.
// It returns stage so call sites read "stage = timer.enter(...)".
func (t *launchStageTimer) enter(stage string) string {
	if t == nil || t.done {
		return stage
	}
	now := t.now()
	t.m.mu.Lock()
	t.completeLocked(now)
	t.m.mu.Unlock()
	t.stage, t.at = launchStageIndex(stage), now
	return stage
}

func (t *launchStageTimer) completeLocked(now time.Time) {
	if t.stage < 0 {
		return
	}
	d := now.Sub(t.at)
	if d < 0 {
		d = 0
	}
	s := &t.m.snap.Stages[t.path][t.stage]
	seconds := d.Seconds()
	placed := false
	for i, upper := range LaunchStageBuckets {
		if seconds <= upper {
			s.Buckets[i]++
			placed = true
			break
		}
	}
	if !placed {
		s.Overflow++
	}
	s.Nanoseconds += uint64(d)
}

// Read the existing launch deadline without retaining the request context.
func (t *launchStageTimer) artifactBudget(ctx context.Context) {
	if t == nil {
		return
	}
	t.artifactBudgetMS = -1
	if deadline, ok := ctx.Deadline(); ok {
		t.artifactBudgetMS = max(0, deadline.Sub(t.at).Milliseconds())
	}
}

// Accumulate repeated work (copies, syncs) within one launch. Time from
// stage entry until the first step belongs to setup.
func (t *launchStageTimer) artifact(step artifactStep, item artifactItem) {
	if t == nil || t.done || t.stage != launchStageIndex("runtime_artifacts") {
		return
	}
	t.measureArtifact(t.now())
	t.artifactPart, t.item = step, item
}

func (t *launchStageTimer) measureArtifact(now time.Time) {
	since := t.artifactSince
	if since.IsZero() {
		since = t.at
	}
	t.activeDuration = max(0, now.Sub(since))
	t.artifactTime[t.artifactPart] += t.activeDuration
	// Compare individual intervals before rounding. Keep the earliest tie.
	if t.activeDuration > t.longest.duration {
		t.longest = artifactInterval{t.artifactPart, t.item, t.activeDuration}
	}
	t.artifactSince = now
}

// beforeCleanup samples the failed artifact stage before unwinding the
// session. Delay logging until cleanup has run and the outcome is known.
func (t *launchStageTimer) beforeCleanup() {
	if t != nil && t.stage == launchStageIndex("runtime_artifacts") {
		t.artifactFailedAt = t.now()
		t.measureArtifact(t.artifactFailedAt)
	}
}

// finish records the launch outcome. On success the current (last) stage is
// completed; on failure the stage the launch was in counts one failure and
// its partial duration stays out of the histogram. A canceled launch
// counts no stage failure.
func (t *launchStageTimer) finish(err error) {
	if t == nil || t.done {
		return
	}
	t.done = true
	now := t.now()
	canceled := errors.Is(err, context.Canceled)
	t.m.mu.Lock()
	switch {
	case err == nil:
		t.completeLocked(now)
		t.m.snap.Launches[t.path][0]++
	case canceled:
		t.m.snap.Launches[t.path][2]++
	default:
		if t.stage >= 0 {
			t.m.snap.Stages[t.path][t.stage].Failures++
		}
		t.m.snap.Launches[t.path][1]++
	}
	t.m.mu.Unlock()
	if err != nil && !t.artifactFailedAt.IsZero() {
		event := "runtime_artifacts_failed"
		if canceled {
			event = "runtime_artifacts_canceled"
		}
		unwindMS := max(0, now.Sub(t.artifactFailedAt).Milliseconds())
		elapsed := max(0, t.artifactFailedAt.Sub(t.at))
		t.logger.Info(event, "path", LaunchPaths[t.path], "elapsed_ms", elapsed.Milliseconds(),
			"entry_budget_ms", t.artifactBudgetMS, "unwind_ms", unwindMS,
			"step", artifactStepNames[t.artifactPart], "active_item", artifactItemNames[t.item], "active_ms", t.activeDuration.Milliseconds(),
			"longest_step", artifactStepNames[t.longest.step], "longest_item", artifactItemNames[t.longest.item], "longest_ms", t.longest.duration.Milliseconds(),
			"setup_ms", t.artifactTime[artifactSetup].Milliseconds(),
			"copy_ms", t.artifactTime[artifactCopy].Milliseconds(), "clone_ms", t.artifactTime[artifactClone].Milliseconds(),
			"root_verify_ms", t.artifactTime[artifactRootVerify].Milliseconds(), "data_verify_ms", t.artifactTime[artifactDataVerify].Milliseconds(),
			"sync_ms", t.artifactTime[artifactSync].Milliseconds())
	}
}
