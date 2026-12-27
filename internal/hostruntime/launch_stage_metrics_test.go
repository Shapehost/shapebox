package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// A fake launch through every stage records each stage's duration in its
// bucket, and the outcome by path; failures and cancellations are told apart
// (OPS-10).
func TestLaunchStageMetricsFakeRun(t *testing.T) {
	m := &LaunchStageMetrics{}
	c := &fakeClock{t: time.Unix(1000, 0)}
	l := m.begin(false, c.now)
	for i, s := range LaunchStages {
		l.enter(s)
		// runtime_cgroup 10ms, runtime_workspace 20ms, ...; guest_ready 2s.
		d := time.Duration(i+1) * 10 * time.Millisecond
		if s == "guest_ready" {
			d = 2 * time.Second
		}
		if s == "runtime_inspect" {
			d = 100 * time.Second
		}
		c.advance(d)
	}
	l.finish(nil)
	l.finish(errors.New("second finish is ignored"))
	l.enter("runtime_cgroup") // after finish: ignored

	r := m.begin(true, c.now)
	r.enter("runtime_cgroup")
	c.advance(time.Millisecond)
	r.enter("guest_ready")
	c.advance(45 * time.Second)
	r.finish(fmt.Errorf("wrapped: %w", context.DeadlineExceeded))

	x := m.begin(true, c.now)
	x.enter("runtime_spawn")
	x.finish(&CheckpointResumeFailure{Stage: "runtime_spawn", Err: context.Canceled})

	s := m.Snapshot()
	start := s.Stages[0]
	if start[0].Buckets[0] != 1 || start[0].Nanoseconds != uint64(10*time.Millisecond) {
		t.Fatalf("runtime_cgroup %+v", start[0])
	}
	gi := launchStageIndex("guest_ready")
	if start[gi].Buckets[6] != 1 || start[gi].Nanoseconds != uint64(2*time.Second) { // le 2.5
		t.Fatalf("guest_ready %+v", start[gi])
	}
	if last := start[len(LaunchStages)-1]; last.Overflow != 1 || last.Failures != 0 {
		t.Fatalf("runtime_inspect %+v", last)
	}
	if s.Launches[0] != [3]uint64{1, 0, 0} {
		t.Fatalf("start launches %v", s.Launches[0])
	}
	resume := s.Stages[1]
	if resume[0].Buckets[0] != 1 || resume[gi].Failures != 1 || resume[gi].Overflow+sum(resume[gi].Buckets[:]) != 0 {
		t.Fatalf("resume stages %+v %+v", resume[0], resume[gi])
	}
	if spawn := resume[launchStageIndex("runtime_spawn")]; spawn.Failures != 0 {
		t.Fatalf("canceled launch counted a stage failure %+v", spawn)
	}
	if s.Launches[1] != [3]uint64{0, 1, 1} {
		t.Fatalf("resume launches %v", s.Launches[1])
	}
	var nilMetrics *LaunchStageMetrics
	nilMetrics.begin(false, nil).enter("runtime_cgroup")
	nilMetrics.begin(false, nil).finish(nil)
}

func sum(v []uint64) (n uint64) {
	for _, x := range v {
		n += x
	}
	return n
}

// The stage set is the boot stage set the resume diagnostics already name,
// so a stage label is always a value CheckpointResumeFailure can carry.
func TestLaunchStagesAreDiagnosticStages(t *testing.T) {
	for _, s := range LaunchStages {
		if !resumeDiagnosticStages[s] {
			t.Errorf("stage %q is not a resume diagnostic stage", s)
		}
	}
}

// Every stage of the shared boot sequence goes through the timer, in order,
// and no stage is assigned around it (OPS-10).
func TestPersistentBootEntersEveryLaunchStage(t *testing.T) {
	b, err := os.ReadFile("persistent_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !regexp.MustCompile(`defer func\(\) \{\n\t\tif err != nil \{\n\t\t\tlaunch\.beforeCleanup\(\)\n`).MatchString(src) {
		t.Fatal("failed launch timing must be captured at cleanup entry")
	}
	beforeCopy, _, found := bytes.Cut(b, []byte("copyPinned("))
	if !found || !bytes.Contains(beforeCopy, []byte("stage = launch.enter(\"runtime_artifacts\")\n\tlaunch.artifactBudget(ctx)")) {
		t.Fatal("artifact budget must use the launch context before copying")
	}
	if !bytes.HasSuffix(beforeCopy, []byte("launch.artifact(artifactCopy, item.role)\n\t\tif e = ")) {
		t.Fatal("each executable copy must start its own timed interval")
	}
	if !strings.Contains(src, `stage = launch.enter("runtime_preparation")
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	cgFile, created, createErr := createRuntimeCgroup(ctx, persistentCgroup, id, p.RuntimeShape())`) {
		t.Fatal("recheck the launch deadline after stage entry before creating the cgroup")
	}
	if !strings.Contains(src, `if e = os.MkdirAll(s.jail, 0700); e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	for _, item := range bootArtifacts(p) {`) {
		t.Fatal("cancellation during jail creation must stay in the workspace interval")
	}
	if !bytes.Contains(b, []byte("launch.artifact(artifactCopy, role)\n\t\t\te = copyPinned(ctx, item.a, dest,")) {
		t.Fatal("each kernel or initrd copy must start its own timed interval")
	}
	enters := regexp.MustCompile(`\n\tstage :?= launch\.enter\("([a-z_]+)"\)`).FindAllStringSubmatch(src, -1)
	if len(enters) != len(LaunchStages) {
		t.Fatalf("%d timed stages, want %d", len(enters), len(LaunchStages))
	}
	for i, e := range enters {
		if e[1] != LaunchStages[i] {
			t.Fatalf("stage %d is %q, want %q", i, e[1], LaunchStages[i])
		}
	}
	if regexp.MustCompile(`\n\tstage = "`).MatchString(src) {
		t.Fatal("a boot stage is assigned without the launch timer")
	}
	if !regexp.MustCompile(`launch := DefaultLaunchStageMetrics\.begin\(restore != nil, nil\)\n(?:\t//[^\n]*\n)*\tdefer func\(\) \{ launch\.finish\(err\) \}\(\)\n`).MatchString(src) {
		t.Fatal("launch timer is not finished by the first deferred call")
	}
}

func TestLaunchStageArtifactFailureTiming(t *testing.T) {
	for _, test := range []struct {
		name, stage string
		restore     bool
		err         error
		elapsed     time.Duration
		wantPath    string
		wantMS      float64
	}{
		{"deadline", "runtime_artifacts", false, fmt.Errorf("private path: %w", context.DeadlineExceeded), 20876543 * time.Microsecond, "start", 20876},
		{"restore", "runtime_artifacts", true, errors.New("private guest data"), -time.Second, "resume", 0},
		{"cancel", "runtime_artifacts", false, fmt.Errorf("private: %w", context.Canceled), time.Second, "start", 1000},
		{"cancel during restore", "runtime_artifacts", true, errors.Join(context.Canceled, errors.New("private cleanup")), 2 * time.Second, "resume", 2000},
		{"later failure", "runtime_network", false, errors.New("private"), time.Second, "", 0},
		{"success", "runtime_artifacts", false, nil, time.Second, "", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := &fakeClock{t: time.Unix(1000, 0)}
			m := &LaunchStageMetrics{}
			launch := m.begin(test.restore, c.now)
			launch.logger = slog.New(slog.NewJSONHandler(&buf, nil))
			launch.enter(test.stage)
			budget := 20 * time.Second
			if test.elapsed < 0 {
				budget = -time.Second
			}
			ctx, cancel := context.WithDeadline(t.Context(), c.now().Add(budget))
			defer cancel()
			launch.artifactBudget(ctx)
			launch.artifact(artifactCopy, itemFirecracker)
			c.advance(test.elapsed)
			if test.err != nil {
				launch.beforeCleanup()
				c.advance(15 * time.Second)
			}
			if buf.Len() != 0 {
				t.Fatal("logged before cleanup")
			}
			launch.finish(test.err)
			launch.finish(test.err)
			if test.wantPath == "" {
				if buf.Len() != 0 {
					t.Fatalf("unexpected log %q", buf.String())
				}
				return
			}
			var event map[string]any
			if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			delete(event, "time")
			delete(event, "level")
			msg := "runtime_artifacts_failed"
			wantMetric := LaunchStageMetric{Failures: 1}
			wantLaunches := [3]uint64{0, 1, 0}
			if errors.Is(test.err, context.Canceled) {
				msg = "runtime_artifacts_canceled"
				wantMetric = LaunchStageMetric{}
				wantLaunches = [3]uint64{0, 0, 1}
			}
			longestStep, longestItem := "copy", "firecracker"
			if test.elapsed <= 0 {
				longestStep, longestItem = "setup", "workspace"
			}
			if !maps.Equal(event, map[string]any{
				"entry_budget_ms": float64(max(0, budget.Milliseconds())), "unwind_ms": 15000.0,
				"msg": msg, "path": test.wantPath, "elapsed_ms": test.wantMS,
				"active_item": "firecracker", "active_ms": test.wantMS,
				"longest_step": longestStep, "longest_item": longestItem, "longest_ms": test.wantMS,
				"step": "copy", "copy_ms": test.wantMS, "clone_ms": float64(0), "setup_ms": float64(0),
				"root_verify_ms": float64(0), "data_verify_ms": float64(0), "sync_ms": float64(0),
			}) {
				t.Fatalf("unexpected fields %v", event)
			}
			snap := m.Snapshot()
			if got := snap.Launches[launch.path]; got != wantLaunches {
				t.Fatalf("launch outcomes %v, want %v", got, wantLaunches)
			}
			if got := snap.Stages[launch.path][launch.stage]; got != wantMetric {
				t.Fatalf("partial stage polluted completed timings %+v", got)
			}
		})
	}
}

func TestLaunchStageArtifactBreakdown(t *testing.T) {
	var buf bytes.Buffer
	c := &fakeClock{t: time.Unix(1000, 0)}
	launch := (&LaunchStageMetrics{}).begin(false, c.now)
	launch.logger = slog.New(slog.NewJSONHandler(&buf, nil))
	launch.enter("runtime_artifacts")
	launch.artifactBudget(context.Background())
	c.advance(2 * time.Millisecond)
	for _, step := range []struct {
		kind artifactStep
		item artifactItem
		ms   int
	}{{artifactCopy, itemFirecracker, 1}, {artifactCopy, itemJailer, 3}, {artifactClone, itemRoot, 5}, {artifactSync, itemRoot, 7},
		{artifactRootVerify, itemRoot, 11}, {artifactSetup, itemRoot, 13}, {artifactClone, itemData, 17}, {artifactSync, itemData, 19}, {artifactDataVerify, itemData, 23}} {
		launch.artifact(step.kind, step.item)
		c.advance(time.Duration(step.ms) * time.Millisecond)
	}
	launch.beforeCleanup()
	c.advance(time.Minute)
	launch.finish(fmt.Errorf("private name: %w", context.DeadlineExceeded))
	var event map[string]any
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	delete(event, "time")
	delete(event, "level")
	if !maps.Equal(event, map[string]any{
		"msg": "runtime_artifacts_failed", "path": "start", "step": "data_verify", "elapsed_ms": 101.0,
		"entry_budget_ms": -1.0, "unwind_ms": 60000.0,
		"active_item": "data", "active_ms": 23.0,
		"longest_step": "data_verify", "longest_item": "data", "longest_ms": 23.0,
		"copy_ms": 4.0, "clone_ms": 22.0, "root_verify_ms": 11.0, "data_verify_ms": 23.0, "setup_ms": 15.0, "sync_ms": 26.0,
	}) {
		t.Fatalf("unexpected artifact times or fields: %v", event)
	}
}

func TestLaunchStageArtifactLongestInterval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second time.Duration
		want   string
	}{
		{"earlier slow copy", 2 * time.Millisecond, "firecracker"},
		{"exact tie keeps first", 8 * time.Millisecond, "firecracker"},
		{"compare before rounding", 8*time.Millisecond + time.Nanosecond, "jailer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := &fakeClock{t: time.Unix(1000, 0)}
			launch := (&LaunchStageMetrics{}).begin(false, c.now)
			launch.logger = slog.New(slog.NewJSONHandler(&buf, nil))
			launch.enter("runtime_artifacts")
			launch.artifact(artifactCopy, itemFirecracker)
			c.advance(8 * time.Millisecond)
			launch.artifact(artifactCopy, itemJailer)
			c.advance(tc.second)
			launch.artifact(artifactSync, itemDirectories)
			c.advance(1 * time.Millisecond)
			launch.beforeCleanup()
			c.advance(time.Second)
			launch.finish(context.DeadlineExceeded)
			var event map[string]any
			if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event["step"] != "sync" || event["active_item"] != "directories" || event["active_ms"] != 1.0 ||
				event["longest_step"] != "copy" || event["longest_item"] != tc.want || event["longest_ms"] != 8.0 ||
				event["copy_ms"] != float64(8+tc.second.Milliseconds()) || event["sync_ms"] != 1.0 || event["unwind_ms"] != 1000.0 {
				t.Fatal("wrong interrupted or longest interval", event)
			}
		})
	}
}
