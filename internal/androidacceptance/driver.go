package androidacceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Driver runs one acceptance sequence. It is single-use.
type Driver struct {
	API      API
	Foreign  ForeignProbe
	Observer Observer
	Ports    PortProber
	Config   Config
	RunID    string
	Identity map[string]string
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error
	// Evidence stores a sanitized artifact (screenshots); nil discards them.
	Evidence func(name string, data []byte) error

	r                      *Report
	start                  time.Time
	source                 machines.Machine
	sourceAdmission        machines.Machine
	binding                androidops.Binding
	display                string
	expected               ProbeScreen
	initialButtonSHA256    string
	operations             []string
	checkpoint             hostruntime.CheckpointPin
	earlierCheckpoints     []hostruntime.CheckpointPin
	resumedRuntime         checkpoint.RuntimeIdentity
	cycle                  int
	admitted               time.Time
	forkAdmission          machines.Machine
	forkUnverified         bool
	placementDrift         bool
	templatePolicyID       string
	snapshotManifestSHA256 string
	snapshotID             string
	snapshotCommandSHA256  string
	snapshotUnverified     bool
	// written holds the durable generation each M6-04 app wrote.
	written map[string]int
}

var errStop = errors.New("dependent step failed")

func (d *Driver) elapsed() float64 { return d.Now().Sub(d.start).Seconds() }

// check records one assertion and reports whether it passed.
func (d *Driver) check(id, scenario, expected string, ok bool, observed string) bool {
	d.r.Assertions = append(d.r.Assertions, Assertion{ID: id, Scenario: scenario, Expected: expected, Passed: ok, Observed: observed, Cycle: d.cycle, AtSecond: d.elapsed()})
	if !ok {
		prefix := id
		if d.cycle > 0 {
			prefix = fmt.Sprintf("%s (cycle %d)", id, d.cycle)
		}
		d.r.Failures = append(d.r.Failures, prefix+": expected "+expected+"; observed "+observed)
	}
	return ok
}

func (d *Driver) fail(id, scenario string, e error) bool {
	return d.check(id, scenario, "operation succeeds", false, e.Error())
}

func (d *Driver) skip(step, reason string) { d.r.Skipped = append(d.r.Skipped, step+": "+reason) }

func (d *Driver) name(label string) string {
	id := d.RunID
	if len(id) > 12 {
		id = id[:12]
	}
	return "ac-" + id + "-" + label
}

func (d *Driver) track(ref string) {
	if ref != "" && !slices.Contains(d.operations, ref) {
		d.operations = append(d.operations, ref)
	}
}

// trackMachine records the machine's creation operation and its current
// runtime operation. Node work paths, cgroups and network namespaces are keyed
// by the runtime (current) operation, which changes on every start and resume,
// so the teardown leak check must cover each incarnation the run observed.
func (d *Driver) trackMachine(m machines.Machine) {
	if !d.matchesTarget(m) {
		d.placementDrift = true
	}
	d.track(m.OperationID)
	d.track(m.CurrentOperationID)
}

// wait polls probe until it reports done, its deadline passes or it errors.
// Read errors fail closed: they are returned, never silently re-polled.
func (d *Driver) wait(ctx context.Context, timeout time.Duration, probe func(context.Context) (bool, string, error)) (string, error) {
	end := d.Now().Add(timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := "not observed"
	check := func() (time.Duration, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		remaining := end.Sub(d.Now())
		if remaining <= 0 {
			return 0, fmt.Errorf("deadline %s exceeded; last observed %s: %w", timeout, last, context.DeadlineExceeded)
		}
		return remaining, nil
	}
	for {
		if _, err := check(); err != nil {
			return last, err
		}
		done, observed, err := probe(ctx)
		if observed != "" {
			last = observed
		}
		if err != nil {
			return last, err
		}
		remaining, err := check()
		if err != nil {
			return last, err
		}
		if done {
			return last, nil
		}
		if err := d.Sleep(ctx, min(remaining, d.Config.PollInterval)); err != nil {
			return last, err
		}
	}
}

var terminalMachine = []string{"deleted", "recovery_required", "resume_refused", "cold_disposed", "cold_target_recovered", "cold_contained_recovered", "checkpoint_damaged", "checkpoint_lost", "awaiting_operator_disposal"}

func (d *Driver) waitMachine(ctx context.Context, id, state string, timeout time.Duration, cleanup bool) (machines.Machine, error) {
	var m machines.Machine
	_, e := d.wait(ctx, timeout, func(ctx context.Context) (bool, string, error) {
		var e error
		if m, e = d.API.Machine(ctx, id); e != nil {
			return false, "", e
		}
		d.trackMachine(m)
		if d.placementDrift && !cleanup {
			return false, "", errPlacement
		}
		observed := m.DesiredState + "/" + m.ObservedState
		if m.ObservedState != state && slices.Contains(terminalMachine, m.ObservedState) {
			return false, observed, errors.New("machine reached terminal state " + m.ObservedState)
		}
		return m.ObservedState == state && (state != "running" || m.RuntimeCurrent), observed, nil
	})
	return m, e
}

var badCheckpoint = []string{"aborting", "aborted", "resume_retiring", "resume_retryable", "resume_recovering", "transitioning", "transition_running", "transition_terminal", "transition_cleaning", "cleaning", "suspend_recovery_required", "suspend_disposed", "suspend_aborting", "suspend_aborted", "damage_fencing", "damage_fenced"}

func (d *Driver) waitCheckpoint(ctx context.Context, id, state string, resume *machines.Command) (machines.CheckpointOperation, error) {
	var c machines.CheckpointOperation
	_, e := d.wait(ctx, d.Config.CheckpointTimeout, func(ctx context.Context) (bool, string, error) {
		var e error
		if c, e = d.API.Checkpoint(ctx, id); e != nil {
			return false, "", e
		}
		// A later matching result cannot repair a contradictory in-flight
		// observation of the checkpoint owner or admitted resume attempt.
		if !d.ownsCheckpoint(c, id) {
			return false, c.ID, errors.New("checkpoint identity differs")
		}
		if state == "running" && !sameResumeCommand(resume, c.ResumeCommand) {
			return false, c.State, errors.New("checkpoint resume differs from admission")
		}
		if c.State != state && slices.Contains(badCheckpoint, c.State) && !(state == "retired" && c.State == "cleaning") {
			return false, c.State, errors.New("checkpoint reached " + c.State)
		}
		return c.State == state, c.State, nil
	})
	return c, e
}

// stageTracker converts staged observations into first-seen/completed times.
type stageTracker struct {
	phase string
	rows  map[string]*StageTiming
	top   int
}

func newStages(phase string) *stageTracker {
	t := &stageTracker{phase: phase, rows: map[string]*StageTiming{}, top: -1}
	for _, s := range append([]string{"control_plane_running"}, Stages...) {
		t.rows[s] = &StageTiming{Phase: phase, Stage: s}
	}
	return t
}

func (t *stageTracker) observe(stage string, at float64) {
	idx := stageIndex(stage)
	row := t.rows[stage]
	if row.FirstObservedAt == nil {
		v := at
		row.FirstObservedAt = &v
	}
	if stage == "ready" && row.CompletedAt == nil {
		v := at
		row.CompletedAt = &v
	}
	for i := 0; i < idx; i++ {
		if r := t.rows[Stages[i]]; r.CompletedAt == nil {
			v := at
			r.CompletedAt = &v
		}
	}
	if idx > t.top {
		t.top = idx
	}
}

func (t *stageTracker) completed(stage string) *float64 { return t.rows[stage].CompletedAt }

func (t *stageTracker) rowsInOrder() []StageTiming {
	var out []StageTiming
	for _, s := range append([]string{"control_plane_running"}, Stages...) {
		out = append(out, *t.rows[s])
	}
	return out
}

var errPlacement = errors.New("machine placement differs from reviewed Android qualification")

func (d *Driver) matchesTarget(m machines.Machine) bool {
	if d.Config.ExpectedTargetSHA256 == "" {
		return true
	}
	if m.ProjectID != d.Config.Project || m.TemplateID != d.Config.TemplateID ||
		!operationID.MatchString(m.NodeID) || !containerID.MatchString(m.NodeGenerationSHA256) {
		return false
	}
	sum := sha256.Sum256([]byte("android-target-v1\n" + m.NodeID + "\n" + m.NodeGenerationSHA256 + "\n"))
	return hex.EncodeToString(sum[:]) == d.Config.ExpectedTargetSHA256
}

// awaitReady polls the control plane until the machine runs, then the node
// observer until the guest's typed staged readiness reports ready.
func (d *Driver) awaitReady(ctx context.Context, phase string, admission machines.Machine, since time.Time) (machines.Machine, Readiness, *stageTracker, error) {
	t := newStages(phase)
	if !d.matchesTarget(admission) {
		return admission, Readiness{}, t, errPlacement
	}
	var m machines.Machine
	var r Readiness
	var incarnation readinessIncarnation
	at := func() float64 { return d.Now().Sub(since).Seconds() }
	_, e := d.wait(ctx, d.Config.ReadinessTimeout, func(ctx context.Context) (bool, string, error) {
		var e error
		if m, e = d.API.Machine(ctx, admission.ID); e != nil {
			return false, "", e
		}
		if !d.matchesTarget(m) {
			d.trackMachine(m)
			return false, "", errPlacement
		}
		if phase == "fork" && !sameRuntimeAdmission(admission, m) {
			return false, "", errors.New("fork inventory identity changed")
		}
		d.trackMachine(m)
		if slices.Contains(terminalMachine, m.ObservedState) {
			return false, m.ObservedState, errors.New("machine reached terminal state " + m.ObservedState)
		}
		if m.ObservedState != "running" || !m.RuntimeCurrent {
			return false, "control plane " + m.ObservedState, nil
		}
		if !sameRuntimeAdmission(admission, m) || m.DesiredState != "running" {
			return false, "", errors.New("running machine differs from admitted runtime")
		}
		row := t.rows["control_plane_running"]
		if row.CompletedAt == nil {
			v := at()
			row.CompletedAt = &v
		}
		if r, e = d.Observer.Readiness(ctx, refOf(m)); e != nil {
			return false, "", e
		}
		if !r.matches(refOf(m)) || r.MachineID != m.ID {
			return false, "", errors.New("readiness observation names a different runtime")
		}
		if !incarnation.observe(r) {
			return false, "", errors.New("invalid or changed Android readiness identity")
		}
		t.observe(r.Stage, at())
		return r.Stage == "ready", "stage " + r.Stage, nil
	})
	d.r.Stages = append(d.r.Stages, t.rowsInOrder()...)
	return m, r, t, e
}

func short(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// android runs one typed action and returns its validated result, or nil and
// the recorded failure detail. It never resubmits an action.
func (d *Driver) android(ctx context.Context, machine string, q AndroidRequest) (*androidops.Result, AndroidOutcome, error) {
	o, e := d.requestAndroid(ctx, machine, q)
	if e != nil {
		return nil, o, e
	}
	if o.Status != "completed" || o.Result == nil {
		return nil, o, fmt.Errorf("Android %s operation %s ended %s %s", q.Action, o.OperationID, o.Status, short(o.Detail))
	}
	return o.Result, o, nil
}

// refusedOutcome reports a definite refusal: the action was read to a terminal
// refusal and produced no result. Errors and unknown outcomes are not refusals.
func refusedOutcome(o AndroidOutcome, e error) bool {
	return e == nil && o.Status == "completed" && operationID.MatchString(o.OperationID) && o.Refused && o.Result == nil
}

func readyDisplay(res *androidops.Result, orientation string) bool {
	return res != nil && res.Display != nil && res.Display.Valid() && res.Display.Ready && res.Display.Orientation == orientation
}

func (d *Driver) describe(ctx context.Context, id string) (*androidops.Result, error) {
	res, _, e := d.android(ctx, id, AndroidRequest{Action: "describe"})
	if e != nil {
		return nil, e
	}
	if !readyDisplay(res, "portrait") {
		return res, errors.New("describe display is not a ready 720x1280 portrait display")
	}
	return res, nil
}

func (d *Driver) screenshot(label string, f *Frame) (string, error) {
	data, sum, e := f.PNG()
	if e != nil {
		return "", e
	}
	if d.r.Screenshots == nil {
		d.r.Screenshots = map[string]string{}
	}
	d.r.Screenshots[label] = sum
	if d.Evidence != nil {
		if e = d.Evidence("screenshots/"+label+".png", data); e != nil {
			return sum, e
		}
	}
	return sum, nil
}

func (d *Driver) readFrame(ctx context.Context, v Viewer) (*Frame, error) {
	start := d.Now()
	f, err := v.Frame(ctx)
	if err != nil {
		return nil, err
	}
	if f == nil || f.ReceivedAt.Before(start) || f.ReceivedAt.After(d.Now()) {
		return nil, errors.New("missing viewer frame or receipt time outside viewer read")
	}
	return f, nil
}

// waitScreen reads frames until the probe screen satisfies want.
func (d *Driver) waitScreen(ctx context.Context, v Viewer, want func(ProbeScreen) bool) (ProbeScreen, *Frame, error) {
	var s ProbeScreen
	var f *Frame
	var previous string
	_, e := d.wait(ctx, d.Config.UITimeout, func(ctx context.Context) (bool, string, error) {
		var e error
		if f, e = d.readFrame(ctx, v); e != nil {
			return false, "", e
		}
		located, le := LocateProbe(f)
		if le != nil {
			previous = ""
			return false, le.Error(), nil
		}
		// Require two consecutive identical observations so a pressed or
		// animating button is never accepted as the settled state.
		settled := located.Swipe+located.ButtonSHA256 == previous
		previous = located.Swipe + located.ButtonSHA256
		s = located
		return settled && want(located), "swipe " + located.Swipe + " button " + located.ButtonSHA256[:12], nil
	})
	return s, f, e
}

func (d *Driver) openViewer(ctx context.Context, machine, orientation string, w, h int, id, scenario string) (Viewer, *Frame, bool) {
	v, e := d.API.OpenViewer(ctx, machine, orientation)
	if e != nil {
		d.fail(id, scenario, e)
		return nil, nil, false
	}
	f, e := d.readFrame(ctx, v)
	if e != nil {
		v.Close()
		d.fail(id, scenario, e)
		return nil, nil, false
	}
	ok := d.check(id, scenario, fmt.Sprintf("complete native %dx%d frame", w, h), f.valid() && f.Width == w && f.Height == h, fmt.Sprintf("%dx%d", f.Width, f.Height))
	if !ok {
		v.Close()
		return nil, nil, false
	}
	return v, f, true
}

// establishState taps the button and swipes right, recording the expected
// probe state that later RAM restores must preserve.
func (d *Driver) establishState(ctx context.Context, v Viewer, prefix string) bool {
	// On the second launch the cold restart must reproduce both settled
	// button images. A cleared swipe alone can hide a retained tap count.
	initial, frame, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool {
		return s.Swipe == SwipeNone && (d.initialButtonSHA256 == "" || s.ButtonSHA256 == d.initialButtonSHA256)
	})
	if !d.check(prefix+".probe_visible", "M6-02 probe visible", "probe activity with swipe area 'none' and original button state", e == nil, errText(e, "swipe "+initial.Swipe+" button "+initial.ButtonSHA256)) {
		return false
	}
	if _, e = d.screenshot(prefix+"-initial", frame); e != nil {
		return d.fail(prefix+".screenshot", "M6-02 screenshot", e)
	}
	if e = v.Tap(ctx, initial.TapX, initial.TapY); e != nil {
		return d.fail(prefix+".tap", "M6-02 tap", e)
	}
	tapped, _, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool {
		return s.Swipe == SwipeNone && s.ButtonSHA256 != initial.ButtonSHA256 &&
			(d.initialButtonSHA256 == "" || s.ButtonSHA256 == d.expected.ButtonSHA256)
	})
	if !d.check(prefix+".tap", "M6-02 tap", "one tap changes the button to the same state on both launches", e == nil, errText(e, "button "+tapped.ButtonSHA256)) {
		return false
	}
	mid := (initial.SwipeTop + initial.SwipeBottom) / 2
	if e = v.Swipe(ctx, 540, mid, 180, mid); e != nil {
		return d.fail(prefix+".swipe_left", "M6-02 swipe", e)
	}
	left, _, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == SwipeLeft })
	if !d.check(prefix+".swipe_left", "M6-02 swipe", "left swipe retains the tapped button state", e == nil && left.ButtonSHA256 == tapped.ButtonSHA256, errText(e, "swipe "+left.Swipe+" button "+left.ButtonSHA256)) {
		return false
	}
	if e = v.Swipe(ctx, 180, mid, 540, mid); e != nil {
		return d.fail(prefix+".swipe_right", "M6-02 swipe", e)
	}
	right, frame, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == SwipeRight })
	if !d.check(prefix+".swipe_right", "M6-02 swipe", "swipe area turns 'right' (amber)", e == nil, errText(e, "swipe "+right.Swipe)) {
		return false
	}
	sum, e := d.screenshot(prefix+"-after-input", frame)
	if !d.check(prefix+".screenshot", "M6-02 screenshot", "native PNG of a complete 720x1280 frame", e == nil && frame.Width == 720 && frame.Height == 1280, errText(e, "png sha256 "+sum)) {
		return false
	}
	d.check(prefix+".button_retained", "M6-02 input", "swipes do not change the tapped button state", right.ButtonSHA256 == tapped.ButtonSHA256, right.ButtonSHA256)
	d.initialButtonSHA256 = initial.ButtonSHA256
	d.expected = right
	return right.ButtonSHA256 == tapped.ButtonSHA256
}

func errText(e error, ok string) string {
	if e != nil {
		return e.Error()
	}
	return ok
}

// ValidADBTargets checks the runbook coverage before creating a machine.
// The operator must still verify ownership and routes from the vantage point.
func ValidADBTargets(targets []string) bool {
	pairs := make(map[netip.Addr]uint8)
	var v4, v6 bool
	for _, target := range targets {
		ap, err := netip.ParseAddrPort(target)
		ip := ap.Addr()
		if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
			return false
		}
		var bit uint8
		switch ap.Port() {
		case androidruntime.ADBServerPort:
			bit = 1
		case androidruntime.ADBDevicePort:
			bit = 2
		default:
			return false
		}
		if pairs[ip]&bit != 0 {
			return false
		}
		pairs[ip] |= bit
		v4 = v4 || ip.Is4()
		v6 = v6 || ip.Is6()
	}
	for _, bits := range pairs {
		if bits != 3 {
			return false
		}
	}
	return v4 && v6
}

// Run executes the complete sequence and always returns a finished report.
func (d *Driver) Run(ctx context.Context) *Report {
	d.Config.defaults()
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Sleep == nil {
		d.Sleep = pause
	}
	d.start = d.Now()
	tasks := []string{"M6-01", "M6-02", "M6-03", "M6-05", "M0-11"}
	if d.Config.Cycles >= 100 {
		tasks = append(tasks, "M0-10")
	}
	if d.Config.M604 != nil {
		tasks = append(tasks, "M6-04")
	}
	d.r = &Report{Version: 1, Kind: "android-managed-acceptance", RunID: d.RunID, TrackerTasks: tasks, StartedAt: d.start, Identity: map[string]string{}, RequestedCycle: d.Config.Cycles, Failures: []string{}, Teardown: map[string]any{}}
	d.r.minimumDwell = d.Config.SuspendDwell.Seconds()
	d.r.ClockToleranceMS = d.Config.ClockTolerance.Milliseconds()
	for k, v := range d.Identity {
		if k != "apk_sha256" && k != "runtime_acceptance_label" && k != "qualification_target_sha256" {
			d.r.Identity[k] = v
		}
	}
	if target := d.Config.ExpectedTargetSHA256; target != "" {
		if !containerID.MatchString(target) {
			d.fail("config", "configuration", errors.New("invalid Android qualification target digest"))
			d.r.finish(d.Now())
			return d.r
		}
		d.r.Identity["qualification_target_sha256"] = target
	}
	sum := sha256.Sum256(d.Config.APK)
	if d.Config.Cycles < 1 || len(d.Config.APK) == 0 || hex.EncodeToString(sum[:]) != d.Config.APKSHA256 {
		d.check("config", "configuration", "at least one cycle and the pinned probe APK bytes", false, fmt.Sprintf("cycles=%d apk_sha256=%s", d.Config.Cycles, hex.EncodeToString(sum[:])))
		d.r.finish(d.Now())
		return d.r
	}
	d.r.Identity["apk_sha256"] = d.Config.APKSHA256
	d.Config.ExternalADBTargets = slices.Clone(d.Config.ExternalADBTargets)
	if d.Ports == nil || !ValidADBTargets(d.Config.ExternalADBTargets) {
		d.check("config", "configuration", "both ADB ports on IPv4 and IPv6", false, "invalid external ADB coverage")
		d.r.finish(d.Now())
		return d.r
	}
	if d.Config.M604 != nil {
		if e := d.Config.M604.Validate(); e != nil {
			d.check("config", "configuration", "a valid pinned M6-04 app set", false, e.Error())
			d.r.finish(d.Now())
			return d.r
		}
		d.m604Identity()
	}
	created := false
	type step struct {
		name string
		fn   func(context.Context) error
	}
	steps := []step{
		{"template", d.stepTemplate},
		{"create_and_cold_readiness", func(ctx context.Context) error { e := d.stepCreate(ctx); created = d.source.ID != ""; return e }},
		{"describe_and_first_frame", d.stepDescribe},
		{"apk_install_launch", d.stepAPK},
		{"orientation_logcat_text", d.stepDeviceOperations},
		{"input_and_screenshot", d.stepInput},
		{"negative_checks", d.stepNegatives},
	}
	if d.Config.M604 != nil {
		steps = append(steps, step{"app_set", d.stepAppSet})
	}
	steps = append(steps, step{"stop_fork_start", d.stepStopForkStart})
	if d.Config.M604 != nil {
		steps = append(steps, step{"graphics_profile", d.stepGraphicsProfile}, step{"concurrent_viewers", d.stepConcurrentViewers})
	}
	steps = append(steps, step{"checkpoint_cycles", d.stepCycles})
	if d.Config.M604 != nil {
		// Leave the probe in the foreground through every RAM check. Only
		// after the final viewer closes, relaunch each app for a readback.
		steps = append(steps, step{"resumed_app_data", func(ctx context.Context) error {
			if !d.verifyDurable(ctx, d.source.ID, "resumed") {
				return errStop
			}
			return nil
		}})
	}
	var stopped error
	for _, s := range steps {
		if stopped != nil {
			d.skip(s.name, "earlier step failed: "+stopped.Error())
			continue
		}
		if e := ctx.Err(); e != nil {
			stopped = e
			d.skip(s.name, "context ended")
			// An interrupted run did not complete its checks; a clean
			// teardown alone must not let it report passed.
			d.check("run_complete", "acceptance run", "every step runs before the context ends", false, fmt.Sprintf("context ended before %s: %v", s.name, e))
			continue
		}
		mark := len(d.r.Failures)
		if e := s.fn(ctx); e != nil {
			stopped = fmt.Errorf("%s: %w", s.name, e)
			if len(d.r.Failures) == mark {
				// A step that stopped the run (for example on cancellation)
				// without recording a failed check still fails the run.
				d.check(s.name, "acceptance step", "step completes", false, stopped.Error())
			}
		}
	}
	if created {
		if stopped != nil && d.Config.KeepOnFailure {
			d.skip("teardown", "retained for investigation (--keep-on-failure)")
			d.r.Teardown["retained"] = true
		} else {
			d.teardown(context.WithoutCancel(ctx))
		}
	}
	d.r.finish(d.Now())
	return d.r
}

// stepResult converts recorded failures since a mark into a stop error.
func (d *Driver) since(mark int) error {
	if len(d.r.Failures) > mark {
		return errStop
	}
	return nil
}

func (d *Driver) stepTemplate(ctx context.Context) error {
	mark := len(d.r.Failures)
	list, e := d.API.Templates(ctx)
	if e != nil {
		d.fail("M6-01.template", "template discovery", e)
		return errStop
	}
	var t *machines.Template
	matches := 0
	for i := range list {
		if list[i].ID == d.Config.TemplateID {
			matches++
			t = &list[i]
		}
	}
	if !d.check("M6-01.template", "template discovery", "configured Android template is listed exactly once with typed Android actions", matches == 1 && t.AndroidActions && t.Android != nil, fmt.Sprintf("matches=%d", matches)) {
		return errStop
	}
	shape := hostruntime.AndroidRuntimeShape()
	d.check("M6-01.template_shape", "template discovery", "pinned Android runtime shape and a declared artifact policy",
		t.Spec.ArtifactPolicyID != "" && t.Spec.ValidRuntimeProfile() && t.Spec.RuntimeProfile != nil && *t.Spec.RuntimeProfile == shape,
		fmt.Sprintf("%+v", t.Spec.RuntimeProfile))
	d.templatePolicyID = t.Spec.ArtifactPolicyID
	l := t.Android.Limitations
	// Only a reviewed release can change the acceptance label. Do not copy
	// an unverified label from template discovery into the run identity.
	limitsMatch := reflect.DeepEqual(l, androidruntime.TemplateLimitations())
	if d.check("M6-05.limitations", "Android compatibility", "decoded limitations match the release, including ADB isolation, ABI support and acceptance label", limitsMatch,
		fmt.Sprintf("version=%d raw_adb=%t play_store=%t play_integrity=%t matches_release=%t", l.Version, l.RawADB, l.PlayStore, l.PlayIntegrity, limitsMatch)) {
		d.r.Identity["runtime_acceptance_label"] = l.RuntimeAcceptance
	}
	// Recovery prefers the top-level disclosure. The Android panel and
	// older servers use the nested one.
	want := androidruntime.AndroidForkDisclosure()
	nested := reflect.DeepEqual(t.Android.ForkDisclosure, want)
	top := t.ForkDisclosure == nil || reflect.DeepEqual(*t.ForkDisclosure, want)
	disks := reflect.DeepEqual(t.Android.SnapshotDisks, androidruntime.SnapshotDisks())
	mounts := reflect.DeepEqual(t.Android.WritableMounts, androidruntime.WritableMounts())
	d.check("M6-03.template_disclosure", "fork disclosure", "fixed Android disclosure in the Android block and at top level when present, exact snapshot disks and writable mounts",
		nested && top && disks && mounts, fmt.Sprintf("nested_ok=%t top_present=%t top_ok=%t disks_ok=%t mounts_ok=%t", nested, t.ForkDisclosure != nil, top, disks, mounts))
	return d.since(mark)
}

func (d *Driver) stepCreate(ctx context.Context) error {
	admitted := d.Now()
	m, e := d.API.CreateMachine(ctx, d.name("create"), d.Config.TemplateID)
	if e != nil {
		d.fail("M6-01.create", "Android machine admission", e)
		return errStop
	}
	d.source, d.sourceAdmission, d.admitted = m, m, admitted
	d.trackMachine(m)
	d.r.Identity["machine_id"] = m.ID
	d.r.Identity["source_create_operation_id"] = m.OperationID
	m, r, t, e := d.awaitReady(ctx, "cold", m, admitted)
	if m.ID != "" {
		d.source = m
	}
	d.r.Identity["node_id"] = m.NodeID
	if e == nil && (m.OperationID != d.r.Identity["source_create_operation_id"] || m.CurrentOperationID != m.OperationID || !operationID.MatchString(m.OperationID)) {
		e = errors.New("initial runtime does not match the creation operation")
	}
	if !d.check("M6-01.cold_readiness", "Android boot/display/ADB/Binder", "staged readiness reaches 'ready' (container, storage, android, binder, adb, display)", e == nil && r.Stage == "ready", errText(e, "stage "+r.Stage)) {
		return errStop
	}
	if v := t.completed("android"); v != nil {
		d.r.sample("android_boot_completed", *v)
	}
	if v := t.completed("ready"); v != nil {
		d.r.sample("android_ready", *v)
	}
	d.binding.GuestBootID, d.binding.ContainerID = r.GuestBootID, r.ContainerID
	d.r.Identity["cold_admission_unix"] = fmt.Sprint(admitted.Unix())
	return nil
}

func (d *Driver) stepDescribe(ctx context.Context) error {
	mark := len(d.r.Failures)
	nodeBoot, nodeContainer := d.binding.GuestBootID, d.binding.ContainerID
	res, e := d.describe(ctx, d.source.ID)
	if e != nil {
		d.fail("M6-01.describe", "typed Android describe", e)
		return errStop
	}
	d.r.sample("android_api_describe", d.Now().Sub(d.admitted).Seconds())
	d.binding, d.display = res.Binding, res.Display.Epoch
	d.check("M6-01.binding_matches_node", "typed Android describe", "API binding boot and container equal the node observation", res.Binding.GuestBootID == nodeBoot && res.Binding.ContainerID == nodeContainer, res.Binding.GuestBootID+" "+res.Binding.ContainerID)
	v, f, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M6-02.first_frame", "native viewer")
	if !ok {
		return errStop
	}
	defer v.Close()
	d.r.sample("android_first_frame", f.ReceivedAt.Sub(d.admitted).Seconds())
	if _, e = d.screenshot("cold-first-frame", f); e != nil {
		d.fail("M6-02.first_frame_png", "native screenshot", e)
	}
	return d.since(mark)
}

func (d *Driver) uploadAPK(ctx context.Context, label, machine, file string, apk []byte, sum, id, scenario string) (Upload, bool) {
	up, err := d.API.UploadAPK(ctx, d.name(label), machine, file, apk, sum)
	if err != nil {
		return Upload{}, d.fail(id, scenario, err)
	}
	c := up.Upload.Command
	if !up.Upload.Valid() || up.TransferID != c.TransferID || c.MachineID != machine ||
		c.Name != file || c.ContentSHA256 != sum || c.Size != int64(len(apk)) {
		return Upload{}, d.fail(id, scenario, errors.New("committed upload differs from the requested APK or machine"))
	}
	return up, d.check(id, scenario, "committed upload of the pinned APK", true, "sha256="+sum)
}

func (d *Driver) stepAPK(ctx context.Context) error {
	up, ok := d.uploadAPK(ctx, "apk", d.source.ID, uploadName(probeUploadLabel), d.Config.APK, d.Config.APKSHA256, "M6-02.apk_upload", "APK upload")
	if !ok {
		return errStop
	}
	b := d.binding
	res, _, e := d.android(ctx, d.source.ID, AndroidRequest{Action: "install", Binding: &b, TransferID: up.TransferID, Upload: &up.Upload})
	if !d.check("M6-02.apk_install", "APK install", "installed base APK hash equals the pinned probe and package is "+ProbePackage, e == nil && res.InstalledSHA256 == d.Config.APKSHA256 && res.Package == ProbePackage, errText(e, func() string {
		if res == nil {
			return ""
		}
		return res.Package + " " + res.InstalledSHA256
	}())) {
		return errStop
	}
	if !d.packagePresent(ctx, d.source.ID, "M6-02.apk_list", "APK list") {
		return errStop
	}
	return d.launch(ctx, d.source.ID, "M6-02.apk_launch")
}

func (d *Driver) packagePresent(ctx context.Context, machine, id, scenario string) bool {
	return d.packagePresentAs(ctx, machine, ProbePackage, id, scenario)
}

func (d *Driver) packagePresentAs(ctx context.Context, machine, pkg, id, scenario string) bool {
	b := d.binding
	res, _, e := d.android(ctx, machine, AndroidRequest{Action: "list", Binding: &b})
	return d.check(id, scenario, "third-party package list contains "+pkg, e == nil && res.Action == "list" && res.Binding == b && slices.Contains(res.Packages, pkg), errText(e, func() string {
		if res == nil {
			return ""
		}
		return strings.Join(res.Packages, ",")
	}()))
}

func (d *Driver) launch(ctx context.Context, machine, id string) error {
	return d.launchAs(ctx, machine, ProbePackage, id)
}

func (d *Driver) launchAs(ctx context.Context, machine, pkg, id string) error {
	b := d.binding
	res, _, e := d.android(ctx, machine, AndroidRequest{Action: "launch", Binding: &b, Package: pkg})
	if !d.check(id, "APK launch", "ordinary launcher activity of "+pkg, e == nil && res.Package == pkg, errText(e, func() string {
		if res == nil {
			return ""
		}
		return res.Activity
	}())) {
		return errStop
	}
	return nil
}

// displayText formats a result's display for a check. It is evaluated before
// the error is inspected, so a failed action (nil result) must not panic.
func displayText(res *androidops.Result) string {
	if res == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%+v", res.Display)
}

func (d *Driver) stepDeviceOperations(ctx context.Context) error {
	b := d.binding
	res, _, e := d.android(ctx, d.source.ID, AndroidRequest{Action: "logcat", Binding: &b})
	d.check("M6-02.logcat", "bounded logcat", "completed, at most 1024 bytes of valid UTF-8 bound to the current incarnation", e == nil && res != nil && len(res.Log) <= androidops.MaxLogBytes, errText(e, func() string {
		if res == nil {
			return ""
		}
		return fmt.Sprintf("%d bytes truncated=%t", len(res.Log), res.LogTruncated)
	}()))
	// The probe has no editable field: typed text must be definitely refused.
	// A transport, read or deadline failure proves nothing and fails the check.
	o, e := d.requestAndroid(ctx, d.source.ID, AndroidRequest{Action: "text", Binding: &b, Text: "acceptance", DisplayEpoch: d.display})
	d.check("M6-02.text_no_focus_refused", "typed text", "text with no focused editable field is definitely refused (not delivered, not unknown)", refusedOutcome(o, e), errText(e, o.Status+" "+short(o.Detail)))
	initial := d.display
	res, _, e = d.android(ctx, d.source.ID, AndroidRequest{Action: "orientation", Binding: &b, Orientation: "landscape", DisplayEpoch: initial})
	if !d.check("M6-02.orientation_landscape", "signed orientation", "ready 1280x720 landscape with a new display epoch", e == nil && readyDisplay(res, "landscape") && res.Display.Epoch != initial, errText(e, displayText(res))) {
		return errStop
	}
	landscape := res.Display.Epoch
	if v, _, ok := d.openViewer(ctx, d.source.ID, "landscape", 1280, 720, "M6-02.orientation_landscape_frame", "signed orientation"); ok {
		v.Close()
	}
	o, e = d.requestAndroid(ctx, d.source.ID, AndroidRequest{Action: "orientation", Binding: &b, Orientation: "portrait", DisplayEpoch: initial})
	d.check("M6-02.orientation_stale_epoch_refused", "signed orientation", "rotation with a stale display epoch is definitely refused", refusedOutcome(o, e), errText(e, o.Status+" "+short(o.Detail)))
	res, _, e = d.android(ctx, d.source.ID, AndroidRequest{Action: "orientation", Binding: &b, Orientation: "portrait", DisplayEpoch: landscape})
	// Returning to the original geometry must not revive its stale display epoch.
	if !d.check("M6-02.orientation_portrait", "signed orientation", "ready 720x1280 portrait with an epoch distinct from both previous displays", e == nil && readyDisplay(res, "portrait") && res.Display.Epoch != landscape && res.Display.Epoch != initial, errText(e, displayText(res))) {
		return errStop
	}
	d.display = res.Display.Epoch
	v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M6-02.orientation_portrait_frame", "signed orientation")
	if !ok {
		return errStop // display state is unknown; later frames cannot be trusted
	}
	v.Close()
	// Logcat, text and stale-epoch failures are recorded but leave the device
	// in a known portrait state, so independent later steps still run.
	return nil
}

func (d *Driver) stepInput(ctx context.Context) error {
	v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M6-02.viewer", "native viewer")
	if !ok {
		return errStop
	}
	defer v.Close()
	if !d.establishState(ctx, v, "M6-02.input") {
		return errStop
	}
	return nil
}

func (d *Driver) exposure(ctx context.Context, m machines.Machine, id string) bool {
	x, e := d.Observer.Exposure(ctx, refOf(m))
	if e != nil {
		return d.fail(id, "ADB exposure", e)
	}
	if !x.matches(refOf(m)) || x.MachineID != m.ID {
		return d.fail(id, "ADB exposure", errors.New("exposure observation names a different runtime"))
	}
	bad := ExposureVerdict(x)
	return d.check(id, "ADB exposure", "ADB only on guest 127.0.0.1, firewall drops present, no guest NIC, no host ADB listener", len(bad) == 0, strings.Join(bad, "; "))
}

// Bind the transient result to this exact typed source, including the epoch.
// This is a consistency check within the authenticated observer channel.
func (s startupCounts) binding(m MachineRef, b androidops.Binding) string {
	raw := strings.Join([]string{"android-startup-v1", m.ID, m.OperationID, m.CurrentOperationID,
		b.GuestBootID, b.AgentEpoch, b.ProfileSHA256, b.ContainerID, b.ContainerEpoch,
		fmt.Sprint(s.BeforeBytes), fmt.Sprint(s.AfterBytes)}, "\n")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// privilege checks the G6.4 boundary: the privileged Android container is
// visible only through the guest, and the node runs it only as a jailed,
// seccomp-filtered, capability-free VMM under its per-VM identity.
func (d *Driver) privilege(ctx context.Context, m machines.Machine, id string) bool {
	const sizes = "M6-05.startup_inspection_bytes"
	ref := refOf(m)
	x, e := d.Observer.Privilege(ctx, ref)
	if e != nil {
		d.check(sizes, "startup inspection", "verified private count pair", false, "unconfirmed")
		return d.fail(id, "privilege boundary", e)
	}
	bad := PrivilegeVerdict(x)
	if x.MachineID != ref.ID || x.OwnerOperation != ref.OperationID || x.CurrentOperation != ref.CurrentOperationID {
		bad = append(bad, "privilege observation names a different runtime")
	}
	if x.GuestContainerID != d.binding.ContainerID {
		bad = append(bad, "privilege observation names a different Android container")
	}
	s := x.Startup
	matched := len(bad) == 0 && ctx.Err() == nil && d.cycle == 0 && ref.ID == d.r.Identity["machine_id"] &&
		ref.OperationID == d.r.Identity["source_create_operation_id"] && ref.CurrentOperationID == ref.OperationID &&
		d.binding.Valid() && s.valid() && s.BindingSHA256 == s.binding(ref, d.binding)
	observed := "unconfirmed"
	if matched {
		observed = fmt.Sprintf("before_bytes=%d after_bytes=%d", s.BeforeBytes, s.AfterBytes)
	}
	d.check(sizes, "startup inspection", "verified private count pair", matched, observed)
	return d.check(id, "privilege boundary", "VMM jailed as per-VM UID/GID with seccomp 2 and no capabilities, alone in its helper cgroup, no NIC; no host container runtime or host process for the Android container; guest reports the privileged container", len(bad) == 0, strings.Join(bad, "; ")) && matched
}

func (d *Driver) stepNegatives(ctx context.Context) error {
	for _, kind := range []string{"exec", "files", "terminals", "previews"} {
		rejected, e := d.API.RawAccess(ctx, d.source.ID, kind)
		ok := e == nil && rejected != nil && rejected.Status == 403 && rejected.Code == "raw_android_access_not_offered"
		// Without the preview gateway the route is absent: exactly 404 not_found.
		if kind == "previews" && d.Config.PreviewDisabled && e == nil && rejected != nil && rejected.Status == 404 && rejected.Code == "not_found" {
			ok = true
		}
		observed := errText(e, "")
		if rejected != nil {
			observed = fmt.Sprintf("%d %s", rejected.Status, rejected.Code)
		}
		d.check("M6-05.raw_"+kind+"_refused", "raw ADB refused", "403 raw_android_access_not_offered for generic "+kind, ok, observed)
	}
	if d.Foreign == nil {
		d.check("M6-05.other_project_denied", "other-project denial", "foreign identity configured", false, "no foreign identity configured")
	} else {
		read, action, e := d.Foreign.Probe(ctx, d.Config.Project, d.source.ID)
		denied := func(status int) bool { return status == 403 || status == 404 }
		ok := e == nil && read != nil && action != nil && denied(read.Status) && denied(action.Status)
		observed := errText(e, "")
		if read != nil && action != nil {
			observed = fmt.Sprintf("read %d %s; action %d %s", read.Status, read.Code, action.Status, action.Code)
		}
		d.check("M6-05.other_project_denied", "other-project denial", "non-member read and typed Android action are refused (403/404)", ok, observed)
	}
	d.exposure(ctx, d.source, "M6-05.adb_loopback_only")
	d.privilege(ctx, d.source, "M6-05.privilege_inside_microvm")
	for _, target := range d.Config.ExternalADBTargets {
		e := d.Ports.Dial(ctx, target)
		// Local network failures, deadline expiry and cancellation do not
		// demonstrate that a reachable node refused the connection.
		refused := ctx.Err() == nil && errors.Is(e, syscall.ECONNREFUSED)
		observed := "inconclusive"
		if refused {
			observed = "connection refused"
		} else if e == nil {
			observed = "connected"
		}
		d.check("M6-05.no_public_adb", "public ADB reachability", "TCP refusal from "+target, refused, observed)
	}
	// Negative checks never change device state; continue regardless.
	return nil
}

// stepStopForkStart stops cleanly, forks from a disk snapshot while the
// source is stopped (one machine of capacity at a time), deletes the fork and
// snapshot, then cold-starts the source and proves durable versus RAM state.
func (d *Driver) stepStopForkStart(ctx context.Context) error {
	sourceIdentity, e := d.Observer.Identity(ctx, refOf(d.source))
	if e != nil {
		d.fail("M6-03.source_identity", "fork identifiers", e)
		sourceIdentity = Identity{}
	} else if sourceIdentity.ContainerID != d.binding.ContainerID || sourceIdentity.MachineID != d.source.ID || !sourceIdentity.matches(refOf(d.source)) {
		d.fail("M6-03.source_identity", "fork identifiers", errors.New("source observation names another runtime or container"))
		sourceIdentity = Identity{}
	} else {
		d.check("M6-03.source_mounts", "snapshot disks", "source disk and writable bind checks returned an Android directory inode", sourceIdentity.AndroidDataInode > 2, fmt.Sprintf("inode=%d", sourceIdentity.AndroidDataInode))
	}
	stop, e := d.API.StopMachine(ctx, d.name("stop-1"), d.source.ID)
	if e == nil && (stop.MachineID != d.source.ID || stop.NodeID != d.source.NodeID ||
		stop.CreateOperationID != d.source.CurrentOperationID || !operationID.MatchString(stop.OperationID) ||
		stop.OperationID == stop.CreateOperationID || !evidenceDigest.MatchString(stop.CommandSHA256)) {
		e = errors.New("stop admission does not match the initial source runtime")
	}
	if e != nil {
		d.fail("M6-01.stop", "clean stop", e)
		return errStop
	}
	m, e := d.waitMachine(ctx, d.source.ID, "stopped", d.Config.LifecycleTimeout, false)
	// A snapshot can faithfully echo a different assignment. Bind the
	// stopped row to the admitted runtime before using it as evidence.
	if e == nil && (!sameRuntimeAdmission(d.sourceAdmission, m) || !sameRuntimeAdmission(d.source, m) ||
		m.DesiredState != "stopped" || !m.RuntimeCurrent || m.CheckpointHeld || m.LifecycleOperationID != stop.OperationID) {
		e = errors.New("stopped inventory does not match the admitted source and stop operation")
	}
	if !d.check("M6-01.stop", "clean stop", "initial runtime stopped by its admitted operation", e == nil, errText(e, m.ObservedState)) {
		return errStop
	}
	d.source = m
	d.fork(ctx, sourceIdentity, stop.CommandSHA256)
	if d.placementDrift {
		d.fail("M6-03.placement", "fork inventory", errPlacement)
		return errStop
	}
	// Do not consume a second runtime or extra disk while cleanup is pending.
	if d.snapshotUnverified || d.forkUnverified || d.forkAdmission.ID != "" || d.snapshotID != "" {
		return errStop
	}
	started := d.Now()
	admission, e := d.API.StartMachine(ctx, d.name("start-1"), d.source.ID)
	if e == nil {
		// The start response names the new incarnation even when polling
		// subsequently fails or sees a newer runtime on the same machine.
		d.trackMachine(admission)
		if admission.ID != m.ID || admission.ProjectID != m.ProjectID || admission.TemplateID != m.TemplateID ||
			admission.NodeID != m.NodeID || admission.NodeGenerationSHA256 == "" || admission.DesiredState != "running" ||
			admission.OperationID != d.r.Identity["source_create_operation_id"] || admission.OperationID != m.OperationID ||
			!operationID.MatchString(admission.CurrentOperationID) || admission.CurrentOperationID == m.OperationID ||
			admission.CurrentOperationID == d.r.Identity["fork_restore_operation_id"] || admission.Generation != m.Generation+1 ||
			admission.AssignmentID == "" || admission.AssignmentID == m.AssignmentID || admission.AssignmentEpoch != m.AssignmentEpoch {
			e = errors.New("cold restart admission does not match stopped source or lacks a new incarnation")
		}
	}
	if !d.check("M6-01.start", "cold restart", "source start admitted after fork and snapshot cleanup", e == nil, errText(e, "admitted")) {
		return errStop
	}
	d.r.Identity["cold_restart_operation_id"] = admission.CurrentOperationID
	m, r, t, e := d.awaitReady(ctx, "cold_restart", admission, started)
	if !d.check("M6-01.cold_restart_readiness", "cold restart", "staged readiness reaches 'ready' after clean stop/start", e == nil && r.Stage == "ready", errText(e, "stage "+r.Stage)) {
		return errStop
	}
	d.source = m
	if v := t.completed("ready"); v != nil {
		d.r.sample("android_cold_restart_ready", *v)
	}
	previous := d.binding
	res, e := d.describe(ctx, d.source.ID)
	if e == nil && (!res.Binding.Valid() || res.Binding.GuestBootID != r.GuestBootID || res.Binding.ContainerID != r.ContainerID) {
		e = errors.New("cold restart describe does not match the observed boot and container")
	}
	if e != nil {
		d.fail("M6-01.cold_restart_describe", "cold restart", e)
		return errStop
	}
	d.binding, d.display = res.Binding, res.Display.Epoch
	if !d.check("M0-10.cold_new_boot", "cold restart", "new guest boot identity after stop/start", res.Binding.GuestBootID != previous.GuestBootID, res.Binding.GuestBootID) {
		return errStop
	}
	if !d.packagePresent(ctx, d.source.ID, "M0-10.cold_package_retained", "app persistence across stop/start") {
		return errStop
	}
	if d.Config.M604 != nil {
		// Findings are recorded; the probe relaunch below brings the device
		// back to a known foreground either way.
		d.verifyDurable(ctx, d.source.ID, "cold")
	}
	if d.launch(ctx, d.source.ID, "M0-10.cold_relaunch") != nil {
		return errStop
	}
	v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M0-10.cold_viewer", "app persistence across stop/start")
	if !ok {
		return errStop
	}
	defer v.Close()
	// Activity RAM state must reset across a cold boundary; durable install remains.
	if !d.establishState(ctx, v, "M0-10.cold") {
		return errStop
	}
	return nil
}

// Pin the capture before polling. The source can restart before teardown,
// so later reads must match the admitted command, not the new assignment.
func (d *Driver) snapshotMatches(s machines.Snapshot) bool {
	if d.snapshotManifestSHA256 != "" && (s.Manifest == nil || !s.Manifest.Valid() ||
		s.ManifestSHA256 != d.snapshotManifestSHA256 || s.Manifest.SHA256() != d.snapshotManifestSHA256) {
		return false
	}
	c := s.Command
	return c.Valid() && c.Action == "create" && s.ID == d.snapshotID && c.SnapshotID == s.ID &&
		c.ArtifactPolicyID == d.templatePolicyID && c.KernelSHA256 == hostruntime.AndroidKernelSHA256 &&
		c.RuntimeProfile != nil && *c.RuntimeProfile == hostruntime.AndroidRuntimeShape() &&
		s.SourceMachineID == d.source.ID && c.SourceMachineID == s.SourceMachineID &&
		s.ProjectID == d.Config.Project && c.ProjectID == s.ProjectID &&
		s.NodeID == c.SourceNodeID && s.CreateOperationID == c.OperationID &&
		s.TemplateID == d.source.TemplateID && s.TemplateID == d.Config.TemplateID && c.SHA256() == d.snapshotCommandSHA256
}

func (d *Driver) fork(ctx context.Context, sourceIdentity Identity, sourceCommandSHA256 string) {
	snap, e := d.API.CreateSnapshot(ctx, d.name("snapshot"), d.source.ID)
	if e != nil {
		d.snapshotUnverified = true
		d.fail("M6-03.snapshot", "snapshot", e)
		return
	}
	c := snap.Command
	d.snapshotID, d.snapshotCommandSHA256 = snap.ID, c.SHA256()
	m := d.source
	if !d.snapshotMatches(snap) || c.SourceNodeID != m.NodeID || c.SourceNodeGenerationSHA256 != m.NodeGenerationSHA256 ||
		c.SourceGeneration != m.Generation || c.SourceAssignmentID != m.AssignmentID || c.SourceAssignmentEpoch != m.AssignmentEpoch ||
		c.SourceStartOperationID != m.CurrentOperationID || c.SourceStartCommandSHA256 != sourceCommandSHA256 ||
		c.StopOperationID != m.LifecycleOperationID ||
		c.DiskOwnerOperationID != m.OperationID || m.OperationID != m.CurrentOperationID {
		d.snapshotID = ""
		d.snapshotUnverified = true
		d.fail("M6-03.snapshot", "snapshot", errors.New("capture does not match stopped machine"))
		return
	}
	d.r.Identity["snapshot_id"] = snap.ID
	_, e = d.wait(ctx, d.Config.LifecycleTimeout, func(ctx context.Context) (bool, string, error) {
		s, e := d.API.Snapshot(ctx, snap.ID)
		if e != nil {
			return false, "", e
		}
		if !d.snapshotMatches(s) {
			return false, "", errors.New("snapshot does not match admitted capture")
		}
		// The generic manifest checks the combined budget. The persistent
		// Android builder fixes each logical disk size independently
		// (scripts/lab/android_persistent_acceptance.py, GEOMETRY).
		if s.State == "ready" && (s.Manifest == nil || !s.Manifest.Valid() ||
			s.Manifest.Root.Bytes != 4<<30 || s.Manifest.Data.Bytes != 8<<30 ||
			s.Manifest.SHA256() != s.ManifestSHA256 || s.Manifest.Command.SHA256() != d.snapshotCommandSHA256) {
			return false, "", errors.New("snapshot disk manifest does not match capture")
		}
		if s.State == "deleted" || s.State == "deleting" {
			return false, s.State, errors.New("snapshot " + s.State)
		}
		snap = s
		return s.State == "ready", s.State, nil
	})
	if !d.check("M6-03.snapshot", "snapshot", "snapshot of the stopped machine is ready with root and data disks", e == nil && snap.Manifest != nil, errText(e, snap.State)) {
		d.deleteSnapshot(ctx, snap.ID, "snapshot-delete", "M6-03.snapshot_delete")
		return
	}
	d.snapshotManifestSHA256 = snap.ManifestSHA256
	// Capture can succeed without an initrd, but the control plane
	// requires one for restore. The verified snapshot is still ours.
	if snap.Command.InitrdSHA256 == "" {
		d.fail("M6-03.restore", "fork", machines.ErrSnapshotInitramfsRequired)
		d.deleteSnapshot(ctx, snap.ID, "snapshot-delete", "M6-03.snapshot_delete")
		return
	}
	admitted := d.Now()
	f, e := d.API.RestoreSnapshot(ctx, d.name("restore"), snap.ID)
	if e == nil {
		e = d.verifyFork(ctx, f, snap)
	}
	if e != nil {
		d.forkUnverified = true
		d.fail("M6-03.restore", "fork", e)
		return
	}
	d.trackMachine(f.Machine)
	d.forkAdmission = f.Machine
	d.r.Identity["fork_machine_id"] = f.Machine.ID
	d.r.Identity["fork_restore_operation_id"] = f.Machine.OperationID
	d.check("M6-03.fork_disclosure", "fork disclosure", "restore response carries the fixed Android fork disclosure", f.Disclosure != nil && reflect.DeepEqual(*f.Disclosure, androidruntime.AndroidForkDisclosure()), fmt.Sprintf("%v", f.Disclosure != nil))
	fm, r, _, e := d.awaitReady(ctx, "fork", f.Machine, admitted)
	if errors.Is(e, errPlacement) {
		// Keep the verified fork and snapshot for teardown. Do not restart the source.
		d.fail("M6-03.fork_readiness", "fork", e)
		return
	}
	if d.check("M6-03.fork_readiness", "fork", "fork reaches staged readiness 'ready'", e == nil && r.Stage == "ready", errText(e, "stage "+r.Stage)) {
		d.r.sample("fork_restore_running", d.Now().Sub(admitted).Seconds())
		res, e := d.describe(ctx, fm.ID)
		if d.check("M6-03.fork_describe", "fork", "typed describe matches the observed fork boot and container", e == nil && res.Binding.GuestBootID == r.GuestBootID && res.Binding.ContainerID == r.ContainerID, errText(e, "stage "+r.Stage)) {
			saved := d.binding
			d.binding = res.Binding
			copied := d.packagePresent(ctx, fm.ID, "M6-03.fork_app_copied", "fork app persistence")
			if copied && fm.ID != d.source.ID && res.Binding.GuestBootID != saved.GuestBootID && res.Binding.ContainerID == saved.ContainerID {
				d.uninstallForkProbe(ctx, fm.ID)
			}
			if d.Config.M604 != nil {
				d.verifyDurable(ctx, fm.ID, "fork")
			}
			d.binding = saved
			d.check("M6-03.fork_new_boot", "fork identifiers", "fork boots with its own guest boot identity", res.Binding.GuestBootID != saved.GuestBootID, res.Binding.GuestBootID)
			d.check("M6-03.fork_container_identity_copied", "fork identifiers", "container identity copied as disclosed", res.Binding.ContainerID == saved.ContainerID, res.Binding.ContainerID)
		}
		fi, e := d.Observer.Identity(ctx, refOf(fm))
		if e != nil {
			d.fail("M6-03.fork_identity", "fork identifiers", e)
		} else if fi.ContainerID != r.ContainerID || fi.MachineID != fm.ID || !fi.matches(refOf(fm)) {
			d.fail("M6-03.fork_identity", "fork identifiers", errors.New("fork observation names another runtime or container"))
		} else {
			// A disk clone preserves ext4 directory inodes. Device numbers are local to each boot.
			d.check("M6-03.fork_mounts", "snapshot disks", "fork disk and writable bind checks preserve the source Android directory inode",
				fi.AndroidDataInode > 2 && fi.AndroidDataInode == sourceIdentity.AndroidDataInode, fmt.Sprintf("inode=%d", fi.AndroidDataInode))
			// A missing identifier on either side cannot prove regeneration.
			machineReset := sourceIdentity.OSMachineID != "" && fi.OSMachineID != "" && fi.OSMachineID != sourceIdentity.OSMachineID
			// guestbootstrap.ResetIdentity writes the admitted machine's hostname before init.
			expectedHost := sha256.Sum256([]byte("ac-" + fm.ID))
			hostReset := sourceIdentity.Hostname != "" && fi.Hostname == hex.EncodeToString(expectedHost[:]) && fi.Hostname != sourceIdentity.Hostname
			// A fresh source may have no host keys. ResetIdentity always
			// publishes a new Ed25519 public key before the fork boots.
			ssh := (sourceIdentity.SSHHostKeys == "" || evidenceDigest.MatchString(sourceIdentity.SSHHostKeys)) &&
				evidenceDigest.MatchString(fi.SSHHostKeys) && fi.SSHHostKeys != sourceIdentity.SSHHostKeys
			d.check("M6-03.platform_identity_reset", "fork identifiers", "fork hostname matches the admitted machine and platform identifiers differ from the source", machineReset && hostReset && ssh, fmt.Sprintf("machine_id_reset=%t hostname_reset=%t ssh_keys_present=%t", machineReset, hostReset, fi.SSHHostKeys != ""))
			// ADB keys may be absent on both sides; the observation says so
			// rather than reporting absent keys as copied.
			d.check("M6-03.android_identifiers_copied", "fork identifiers", "ANDROID_ID copied as disclosed; ADB keys equal (copied, or absent on both)", fi.AndroidID != "" && fi.AndroidID == sourceIdentity.AndroidID && fi.ADBKeys == sourceIdentity.ADBKeys, fmt.Sprintf("android_id_copied=%t adb_keys_equal=%t adb_keys_present=%t", fi.AndroidID == sourceIdentity.AndroidID, fi.ADBKeys == sourceIdentity.ADBKeys, fi.ADBKeys != ""))
		}
	}
	d.deleteFork(ctx, "fork-delete", "M6-03.fork_delete")
	d.deleteSnapshot(ctx, snap.ID, "snapshot-delete", "M6-03.snapshot_delete")
}

// Inventory independently associates the restore operation with a machine.
// A response naming another machine must never become a deletion target.
func (d *Driver) verifyFork(ctx context.Context, f ForkResult, snap machines.Snapshot) error {
	m, op := f.Machine, f.Operation
	if m.ID == "" || m.ID == d.source.ID || m.ProjectID != snap.ProjectID || m.TemplateID != snap.TemplateID ||
		m.NodeID != snap.NodeID || m.NodeGenerationSHA256 == "" || m.AssignmentID == "" || m.AssignmentID == d.source.AssignmentID ||
		m.Generation != 1 || m.AssignmentEpoch != 1 || m.OperationID == "" || m.OperationID == d.source.OperationID ||
		m.CurrentOperationID != m.OperationID || op.ID != m.OperationID || op.ProjectID != m.ProjectID ||
		op.Action != "machine.restore" || op.DesiredState.Target != snap.ID {
		return errors.New("restore does not match the admitted snapshot")
	}
	current, err := d.API.Machine(ctx, m.ID)
	if err != nil {
		return err
	}
	if !sameRuntimeAdmission(m, current) {
		return errors.New("restore does not match machine inventory")
	}
	return nil
}

func sameRuntimeAdmission(m, current machines.Machine) bool {
	return current.ID == m.ID && current.ProjectID == m.ProjectID && current.TemplateID == m.TemplateID &&
		current.NodeID == m.NodeID && current.NodeGenerationSHA256 == m.NodeGenerationSHA256 &&
		current.Generation == m.Generation && current.AssignmentID == m.AssignmentID && current.AssignmentEpoch == m.AssignmentEpoch &&
		current.OperationID == m.OperationID && current.CurrentOperationID == m.CurrentOperationID
}

// Inventory marks a deleted observation current even after the runtime exits.
func deletionConfirmed(m machines.Machine) bool {
	return m.ObservedState == "deleted" && m.DesiredState == "deleted" && m.RuntimeCurrent && !m.CheckpointHeld
}

func (d *Driver) deleteFork(ctx context.Context, label, check string) {
	id := d.forkAdmission.ID
	current, err := d.API.Machine(ctx, id)
	if err != nil || !sameRuntimeAdmission(d.forkAdmission, current) {
		d.fail(check, "fork cleanup", errors.New("cannot verify original fork in inventory"))
		return
	}
	if current.ObservedState == "deleted" {
		if !deletionConfirmed(current) {
			d.fail(check, "fork cleanup", errors.New("inconsistent fork deletion in inventory"))
			return
		}
		d.forkAdmission = machines.Machine{}
		return
	}
	if e := d.API.DeleteMachine(ctx, d.name(label), id); e != nil {
		d.fail(check, "fork cleanup", e)
		return
	}
	deleted, e := d.waitMachine(ctx, id, "deleted", d.Config.LifecycleTimeout, true)
	if e == nil && (!sameRuntimeAdmission(d.forkAdmission, deleted) || !deletionConfirmed(deleted)) {
		e = errors.New("deleted machine does not match the fork")
	}
	if d.check(check, "fork cleanup", "fork machine deleted", e == nil, errText(e, "deleted")) {
		d.forkAdmission = machines.Machine{}
	}
}

func (d *Driver) deleteSnapshot(ctx context.Context, id, label, check string) {
	if e := d.API.DeleteSnapshot(ctx, d.name(label), id); e != nil {
		d.fail(check, "snapshot cleanup", e)
		return
	}
	_, e := d.wait(ctx, d.Config.LifecycleTimeout, func(ctx context.Context) (bool, string, error) {
		s, e := d.API.Snapshot(ctx, id)
		if e != nil {
			return false, "", e
		}
		if !d.snapshotMatches(s) {
			return false, "", errors.New("snapshot cleanup does not match capture")
		}
		return s.State == "deleted", s.State, nil
	})
	if d.check(check, "snapshot cleanup", "snapshot deleted", e == nil, errText(e, "deleted")) {
		d.snapshotID = ""
	}
}

func (d *Driver) stepCycles(ctx context.Context) error {
	defer func() { d.cycle = 0 }()
	for i := 1; i <= d.Config.Cycles; i++ {
		d.cycle = i
		mark := len(d.r.Failures)
		c := Cycle{Cycle: i}
		started := d.Now()
		e := d.runCycle(ctx, &c)
		c.TotalSeconds = d.Now().Sub(started).Seconds()
		c.Failures = append([]string(nil), d.r.Failures[mark:]...)
		c.Passed = e == nil && len(c.Failures) == 0
		d.r.Cycles = append(d.r.Cycles, c)
		if !c.Passed {
			return errStop
		}
		d.r.sample("checkpoint_cycle", c.TotalSeconds)
	}
	return nil
}

func (d *Driver) runCycle(ctx context.Context, c *Cycle) error {
	previous := d.checkpoint
	before := d.binding
	t := d.Now()
	cp, e := d.API.CheckpointAction(ctx, d.name(fmt.Sprintf("suspend-%d", c.Cycle)), "suspend", d.source.ID)
	if e != nil {
		d.fail("M0-10.suspend", "checkpoint", e)
		return errStop
	}
	admitted := cp
	c.CheckpointID = cp.ID
	if previous.CheckpointID != "" {
		d.earlierCheckpoints = append(d.earlierCheckpoints, previous)
	}
	d.checkpoint = hostruntime.CheckpointPin{CheckpointID: cp.ID}
	var suspended machines.Machine
	cp, e = d.waitCheckpoint(ctx, cp.ID, "suspended", nil)
	if e == nil {
		suspended, e = d.waitMachine(ctx, d.source.ID, "suspended", d.Config.CheckpointTimeout, false)
	}
	// Only the first suspend follows a cold start. Later exits must
	// identify the exact process returned by the preceding warm resume.
	if e == nil && c.Cycle > 1 && cp.SuspendReceipt != nil && cp.SuspendReceipt.SourceExit.Runtime != d.resumedRuntime {
		e = errors.New("suspend exit runtime differs from previous resume")
	}
	if !d.check("M0-10.suspend", "checkpoint", "checkpoint and machine suspended with a matching source-exit receipt", e == nil && cp.ID != previous.CheckpointID && d.suspendedCheckpoint(admitted, cp, suspended), errText(e, cp.State)) {
		return errStop
	}
	c.SourceRuntimeSHA256 = runtimeDigest(cp.SuspendReceipt.SourceExit.Runtime)
	d.checkpoint.ManifestSHA256 = cp.SuspendReceipt.Manifest.SHA256()
	c.SuspendSeconds = d.Now().Sub(t).Seconds()
	d.r.sample("checkpoint_suspend", c.SuspendSeconds)
	dwell := d.Now()
	if e = d.Sleep(ctx, d.Config.SuspendDwell); e != nil {
		d.fail("M0-10.dwell", "checkpoint dwell", e)
		return errStop
	}
	t = d.Now()
	c.DwellSeconds = t.Sub(dwell).Seconds()
	if cp, e = d.API.CheckpointAction(ctx, d.name(fmt.Sprintf("resume-%d", c.Cycle)), "resume", d.source.ID); e != nil {
		d.fail("M0-10.resume", "restore", e)
		return errStop
	}
	admitted = cp
	cp, e = d.waitCheckpoint(ctx, c.CheckpointID, "running", admitted.ResumeCommand)
	var m machines.Machine
	if e == nil {
		m, e = d.waitMachine(ctx, d.source.ID, "running", d.Config.CheckpointTimeout, false)
	}
	// The resume must restore this cycle's checkpoint, not another one.
	warm := e == nil && d.resumedCheckpoint(admitted, cp, m)
	if !d.check("M0-10.resume", "restore", "warm RAM resume (command v5 machine.resume) of this cycle's manifest reaches running with a matching runtime receipt", e == nil && warm, errText(e, fmt.Sprintf("%s warm=%t", cp.State, warm))) {
		return errStop
	}
	d.source = m
	d.resumedRuntime = cp.ResumeReceipt.Runtime
	c.ResumeRuntimeSHA256 = runtimeDigest(d.resumedRuntime)
	c.ResumeOperationID = m.CurrentOperationID
	c.ResumeSeconds = d.Now().Sub(t).Seconds()
	d.r.sample("checkpoint_resume", c.ResumeSeconds)
	verify := d.Now()
	r, e := d.Observer.Readiness(ctx, refOf(m))
	if !d.check("M0-10.binder_display_ready", "Binder/display", "node staged readiness 'ready' (Binder, ADB, display) on the same guest boot and container", e == nil && r.Stage == "ready" && r.MachineID == m.ID && r.matches(refOf(m)) && r.GuestBootID == before.GuestBootID && r.ContainerID == before.ContainerID, errText(e, r.Stage+" "+r.GuestBootID)) {
		return errStop
	}
	res, e := d.describe(ctx, d.source.ID)
	if !d.check("M0-10.same_incarnation", "RAM restore", "same guest boot, agent epoch, profile, container and container epoch after resume", e == nil && before.Valid() && res.Binding == before, errText(e, func() string {
		if res == nil {
			return ""
		}
		return fmt.Sprintf("boot %s container_epoch %s agent_match=%t profile_match=%t", res.Binding.GuestBootID, res.Binding.ContainerEpoch, res.Binding.AgentEpoch == before.AgentEpoch, res.Binding.ProfileSHA256 == before.ProfileSHA256)
	}())) {
		return errStop
	}
	d.binding, d.display = res.Binding, res.Display.Epoch
	if !d.exposure(ctx, m, "M0-10.adb_loopback_only") {
		return errStop
	}
	if s, e := d.Observer.Clock(ctx, refOf(m)); e != nil {
		d.fail("M0-10.clock", "clock", e)
		return errStop
	} else if !s.validFor(refOf(m)) {
		d.fail("M0-10.clock", "clock", errors.New("invalid resume clock sample"))
		return errStop
	} else {
		c.ClockSample = &s
		tol := d.r.ClockToleranceMS
		skew, within := s.compare(tol)
		c.ClockSkewMS = &skew
		if !d.check("M0-10.clock", "clock", fmt.Sprintf("guest realtime within %dms of host after resume", tol), within, fmt.Sprintf("skew %dms", skew)) {
			return errStop
		}
	}
	v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M0-10.display", "display")
	if !ok {
		return errStop
	}
	defer v.Close()
	want := d.expected
	got, f, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == want.Swipe && s.ButtonSHA256 == want.ButtonSHA256 })
	if !d.check("M0-10.app_state", "app state", "probe RAM state (tap count, swipe "+want.Swipe+") preserved across resume", e == nil, errText(e, "swipe "+got.Swipe+" button "+got.ButtonSHA256)) {
		return errStop
	}
	d.r.sample("checkpoint_resume_to_frame", f.ReceivedAt.Sub(t).Seconds())
	// Prove input after restore and change state for the next cycle.
	next, x1, x2 := SwipeLeft, 540, 180
	if want.Swipe == SwipeLeft {
		next, x1, x2 = SwipeRight, 180, 540
	}
	mid := (got.SwipeTop + got.SwipeBottom) / 2
	if e = v.Swipe(ctx, x1, mid, x2, mid); e == nil {
		got, _, e = d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == next })
	}
	// Never carry an accidental tap forward as the next cycle's baseline.
	if !d.check("M0-10.input_after_resume", "input", "swipe after resume turns the area '"+next+"' without changing the tap count", e == nil && got.ButtonSHA256 == want.ButtonSHA256, errText(e, "swipe "+got.Swipe+" button "+got.ButtonSHA256)) {
		return errStop
	}
	d.expected = got
	c.VerifySeconds = d.Now().Sub(verify).Seconds()
	if previous.CheckpointID != "" {
		t = d.Now()
		if admitted, e = d.API.Collect(ctx, d.name(fmt.Sprintf("collect-%d", c.Cycle)), previous.CheckpointID); e != nil {
			d.fail("M0-10.collect", "checkpoint collection", e)
			return errStop
		}
		old, e := d.waitCheckpoint(ctx, previous.CheckpointID, "retired", nil)
		ok := e == nil && d.collectedCheckpoint(admitted, old, previous)
		if !d.check("M0-10.collect", "checkpoint collection", "previous checkpoint retired with artifacts and backing removed", ok, errText(e, old.State)) {
			return errStop
		}
		c.CollectSeconds = d.Now().Sub(t).Seconds()
		d.r.sample("checkpoint_collect", c.CollectSeconds)
	}
	return nil
}

// The source can acquire a new runtime during restart or resume, including
// when the driver loses the response. Its creation identity stays fixed.
func (d *Driver) checkSource(m machines.Machine) error {
	a := d.sourceAdmission
	if m.ID != a.ID || m.ProjectID != d.Config.Project || m.ProjectID != a.ProjectID ||
		m.NodeID != a.NodeID || m.OperationID != a.OperationID || !operationID.MatchString(a.OperationID) {
		return errors.New("inventory does not match the admitted source")
	}
	if m.ObservedState == "deleted" && !deletionConfirmed(m) {
		return fmt.Errorf("source observed deleted with desired_state=%q runtime_current=%t checkpoint_held=%t", m.DesiredState, m.RuntimeCurrent, m.CheckpointHeld)
	}
	return nil
}

// teardown deletes everything the run created through typed product paths and
// then asks the node observer for leftovers of every operation it observed.
func (d *Driver) teardown(ctx context.Context) {
	mark := len(d.r.Failures)
	d.r.Teardown["attempted"] = true
	// An interrupted fork step leaves its fork or snapshot for teardown.
	if d.forkUnverified {
		d.fail("teardown.fork_delete", "fork cleanup", errors.New("unverified restore requires reconciliation"))
	}
	if d.forkAdmission.ID != "" {
		d.deleteFork(ctx, "teardown-fork-delete", "teardown.fork_delete")
	}
	if d.snapshotUnverified {
		d.fail("teardown.snapshot_delete", "snapshot cleanup", errors.New("unverified capture requires reconciliation"))
	}
	if d.snapshotID != "" && !d.forkUnverified {
		if s, e := d.API.Snapshot(ctx, d.snapshotID); e != nil || !d.snapshotMatches(s) {
			d.fail("teardown.snapshot_delete", "snapshot cleanup", errors.New("snapshot identity changed"))
		} else if s.State != "deleted" {
			d.deleteSnapshot(ctx, d.snapshotID, "teardown-snapshot-delete", "teardown.snapshot_delete")
		}
	}
	m, e := d.API.Machine(ctx, d.sourceAdmission.ID)
	if e == nil {
		d.trackMachine(m)
		e = d.checkSource(m)
	}
	if e != nil {
		d.fail("teardown.read", "teardown", e)
	}
	if e == nil && m.ObservedState == "deleted" {
		// Deletion may have completed elsewhere. Inspect any retained receipt
		// without issuing another stop or delete.
		verified := true
		if d.checkpoint.CheckpointID != "" {
			cp, err := d.API.Checkpoint(ctx, d.checkpoint.CheckpointID)
			verified = err == nil && d.cleanedCheckpoint(cp, m.LifecycleOperationID) && cp.CleanupMatchesMachine(m)
			d.check("teardown.checkpoint_delete", "teardown", existingCheckpointCleanup, verified, errText(err, cp.State))
		}
		if verified {
			d.check("teardown.deleted", "teardown", "machine observed deleted", true, "already deleted")
		}
	} else if e == nil {
		if m.ObservedState == "running" || m.DesiredState == "running" {
			if _, e = d.API.StopMachine(ctx, d.name("teardown-stop"), m.ID); e == nil {
				m, e = d.waitMachine(ctx, m.ID, "stopped", d.Config.LifecycleTimeout, true)
				if e == nil {
					e = d.checkSource(m)
				}
			}
			d.check("teardown.stop", "teardown", "machine stopped", e == nil, errText(e, m.ObservedState))
		}
		var cleanup *machines.CheckpointOperation
		if e == nil && d.checkpoint.CheckpointID != "" {
			var admitted machines.CheckpointOperation
			if admitted, e = d.API.CheckpointAction(ctx, d.name("teardown-checkpoint-delete"), "checkpoint-delete", m.ID); e == nil {
				var c machines.CheckpointOperation
				c, e = d.waitCheckpoint(ctx, d.checkpoint.CheckpointID, "retired", nil)
				if e == nil && (!d.ownsCheckpoint(admitted, d.checkpoint.CheckpointID) || admitted.CleanupCommand == nil ||
					!d.cleanedCheckpoint(c, admitted.CleanupCommand.OperationID) || admitted.CleanupCommand.SHA256() != c.CleanupCommand.SHA256()) {
					e = errors.New("checkpoint cleanup lacks removal proof matching the original suspend manifest")
				}
				if e == nil {
					cleanup = &c
				}
			}
			d.check("teardown.checkpoint_delete", "teardown", requestedCheckpointCleanup, e == nil, errText(e, "retired"))
		} else if e == nil {
			e = d.API.DeleteMachine(ctx, d.name("teardown-delete"), m.ID)
			d.check("teardown.delete_admitted", "teardown", "delete admitted", e == nil, errText(e, "admitted"))
		}
		if e == nil {
			m, e = d.waitMachine(ctx, m.ID, "deleted", d.Config.LifecycleTimeout, true)
			if e == nil {
				e = d.checkSource(m)
			}
			if e == nil && cleanup != nil && !cleanup.CleanupMatchesMachine(m) {
				e = errors.New("deleted source runtime or lifecycle operation differs from checkpoint cleanup")
			}
			d.check("teardown.deleted", "teardown", "machine observed deleted", e == nil, errText(e, "deleted"))
		}
	}
	// Even an empty scan on the reviewed node cannot account for
	// operations observed on a different node or generation.
	leaks, e := d.Observer.Leaks(ctx, slices.Clone(d.operations))
	if d.placementDrift {
		d.fail("teardown.leaks", "leak check", errors.New("observer cannot certify cleanup after placement drift"))
	} else if e != nil {
		d.fail("teardown.leaks", "leak check", e)
	} else {
		d.r.scannedOperations = slices.Clone(leaks.Operations)
		d.check("teardown.leaks", "leak check", "no live process, work path, cgroup, namespace or host ADB listener for any run operation", leaks.matches(d.operations) && leaks.Empty(), fmt.Sprintf("%+v", leaks))
	}
	d.r.Teardown["operations"] = d.operations
	d.r.Teardown["passed"] = len(d.r.Failures) == mark
}

// Remove only the disposable fork's copy. Cold restart must still find
// and launch the original probe on the source.
func (d *Driver) uninstallForkProbe(ctx context.Context, machine string) {
	b := d.binding
	res, _, err := d.android(ctx, machine, AndroidRequest{Action: "uninstall", Binding: &b, Package: ProbePackage})
	if !d.check("M6-02.apk_uninstall", "fork probe removal", "uninstall "+ProbePackage+" on the fork", err == nil && res.Action == "uninstall" && res.Binding == b && res.Package == ProbePackage, errText(err, machine)) {
		return
	}
	res, _, err = d.android(ctx, machine, AndroidRequest{Action: "list", Binding: &b})
	d.check("M6-02.apk_removed", "fork probe removal", "third-party package list lacks "+ProbePackage, err == nil && res.Action == "list" && res.Binding == b && !slices.Contains(res.Packages, ProbePackage), errText(err, machine))
}

// requestAndroid pins each action to the verified running operation. A restart
// or resume replaces the source start ID. A restored fork has its own ID.
func (d *Driver) requestAndroid(ctx context.Context, machine string, q AndroidRequest) (AndroidOutcome, error) {
	if machine == "" {
		return AndroidOutcome{}, errors.New("Android action target is empty")
	}
	switch machine {
	case d.source.ID:
		q.ExpectedStartOperationID = d.source.CurrentOperationID
	case d.forkAdmission.ID:
		q.ExpectedStartOperationID = d.forkAdmission.CurrentOperationID
	default:
		return AndroidOutcome{}, errors.New("Android action target is outside this run")
	}
	return d.API.Android(ctx, machine, q)
}
