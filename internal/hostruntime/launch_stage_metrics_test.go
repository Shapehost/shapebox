package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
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
