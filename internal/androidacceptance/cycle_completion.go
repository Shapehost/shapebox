package androidacceptance

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/androidops"
)

// checkCycleEvidence is the final cross-check on a candidate pass. The
// runtime receipt checks happen at each transition. This accounts for the
// complete sequence, including the last cycle, before issuing the verdict.
func (r *Report) checkCycleEvidence() error {
	n := r.RequestedCycle
	if n < 1 || len(r.Cycles) != n {
		return fmt.Errorf("recorded %d of %d requested cycles", len(r.Cycles), n)
	}
	if r.Teardown["attempted"] != true || r.Teardown["passed"] != true || r.Teardown["retained"] == true {
		return fmt.Errorf("missing completed teardown")
	}
	operations, ok := r.Teardown["operations"].([]string)
	if !ok || !slices.Equal(operations, r.scannedOperations) {
		return fmt.Errorf("teardown operation list differs from observer scan")
	}
	for _, metric := range []string{"checkpoint_cycle", "checkpoint_suspend", "checkpoint_resume", "checkpoint_resume_to_frame", "checkpoint_collect"} {
		want := n
		if metric == "checkpoint_collect" {
			want--
		}
		v := r.samples[metric]
		if len(v) != want {
			return fmt.Errorf("%s has %d samples, expected %d", metric, len(v), want)
		}
		for _, s := range v {
			if s <= 0 || math.IsNaN(s) || math.IsInf(s, 0) {
				return fmt.Errorf("invalid %s duration", metric)
			}
		}
	}

	for i, c := range r.Cycles {
		if c.TotalSeconds != r.samples["checkpoint_cycle"][i] ||
			c.SuspendSeconds != r.samples["checkpoint_suspend"][i] || c.ResumeSeconds != r.samples["checkpoint_resume"][i] ||
			(i > 0 && c.CollectSeconds != r.samples["checkpoint_collect"][i-1]) {
			return fmt.Errorf("inconsistent timing at cycle %d", i+1)
		}
	}
	return r.checkSequence(operations, r.samples["checkpoint_resume_to_frame"], r.minimumDwell)
}

var evidenceDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func oppositeSwipe(direction string) string {
	if direction == SwipeRight {
		return SwipeLeft
	}
	return SwipeRight
}

// The cold launch must reset the probe and reproduce the first launch's
// one-tap state before any graphics or checkpoint inputs.
func (r *Report) checkpointBaseline(coldBoot string) (string, string, error) {
	direction := SwipeRight
	var initial, button string
	var setup []Assertion
	started := false
	for _, a := range r.Assertions {
		started = started || a.Cycle != 0
		switch {
		case a.ID == "M6-02.apk_upload", a.ID == "M6-02.apk_install", a.ID == "M6-02.apk_list", a.ID == "M6-02.apk_launch",
			a.ID == "M0-10.cold_package_retained", a.ID == "M0-10.cold_relaunch",
			strings.HasPrefix(a.ID, "M6-02.input."), strings.HasPrefix(a.ID, "M0-10.cold."),
			a.ID == "M0-10.cold_new_boot", a.ID == "M6-04.graphics_script",
			a.ID == "M6-04.concurrent_same_state", a.ID == "M6-04.concurrent_input_visible":
			// Six APK checks, two six-step launches, the boot boundary, graphics and two checks per viewer.
			if started || !a.Passed || len(setup) >= 20+2*MaxConcurrentViewers {
				return "", "", fmt.Errorf("invalid checkpoint setup assertion %s", a.ID)
			}
			switch a.ID {
			case "M6-02.input.probe_visible":
				initial = strings.TrimPrefix(a.Observed, "swipe "+SwipeNone+" button ")
			case "M6-02.input.button_retained":
				button = a.Observed
			}
			setup = append(setup, a)
		}
	}
	match := func(id, observed string) bool {
		if len(setup) == 0 || setup[0].ID != id || setup[0].Observed != observed {
			return false
		}
		setup = setup[1:]
		return true
	}
	// M6-04 may add other packages before the cold restart. Require the
	// exact probe in each canonical list and its own launcher on each boot.
	app := func(list, activity string) bool {
		if len(setup) < 2 || setup[0].ID != list || setup[1].ID != activity || !androidops.ValidActivity(setup[1].Observed, ProbePackage) {
			return false
		}
		packages := strings.SplitN(setup[0].Observed, ",", androidops.MaxPackages+1)
		if len(packages) > androidops.MaxPackages || !slices.Contains(packages, ProbePackage) {
			return false
		}
		for i, p := range packages {
			if !androidops.ValidPackage(p) || (i > 0 && packages[i-1] >= p) {
				return false
			}
		}
		setup = setup[2:]
		return true
	}
	launch := func(prefix string) bool {
		png := r.Screenshots[prefix+"-after-input"]
		before := r.Screenshots[prefix+"-initial"]
		return before != png && evidenceDigest.MatchString(before) && evidenceDigest.MatchString(png) &&
			match(prefix+".probe_visible", "swipe "+SwipeNone+" button "+initial) &&
			match(prefix+".tap", "button "+button) &&
			match(prefix+".swipe_left", "swipe "+SwipeLeft+" button "+button) &&
			match(prefix+".swipe_right", "swipe "+SwipeRight) &&
			match(prefix+".screenshot", "png sha256 "+png) &&
			match(prefix+".button_retained", button)
	}
	apk := r.Identity["apk_sha256"]
	if !evidenceDigest.MatchString(apk) || !match("M6-02.apk_upload", "sha256="+apk) ||
		!match("M6-02.apk_install", ProbePackage+" "+apk) || !app("M6-02.apk_list", "M6-02.apk_launch") {
		return "", "", fmt.Errorf("inconsistent probe APK installation")
	}
	if !evidenceDigest.MatchString(initial) || !evidenceDigest.MatchString(button) || initial == button ||
		!launch("M6-02.input") || !match("M0-10.cold_new_boot", coldBoot) ||
		!app("M0-10.cold_package_retained", "M0-10.cold_relaunch") || !launch("M0-10.cold") {
		return "", "", fmt.Errorf("inconsistent cold probe state")
	}
	if slices.Contains(r.TrackerTasks, "M6-04") {
		swipes, err := strconv.Atoi(r.Identity["graphics_swipes"])
		viewers, viewerErr := strconv.Atoi(r.Identity["concurrent_viewers"])
		if err != nil || swipes < 1 || swipes > MaxGraphicsSwipes || strconv.Itoa(swipes) != r.Identity["graphics_swipes"] ||
			viewerErr != nil || viewers < 1 || viewers > MaxConcurrentViewers || strconv.Itoa(viewers) != r.Identity["concurrent_viewers"] {
			return "", "", fmt.Errorf("invalid graphics swipe or viewer count")
		}
		if swipes%2 == 1 {
			direction = oppositeSwipe(direction)
		}
		if !match("M6-04.graphics_script", fmt.Sprintf("%d swipes, final %s", swipes, direction)) {
			return "", "", fmt.Errorf("inconsistent graphics swipe state")
		}
		// All viewers see the graphics result, then the same single swipe.
		for _, id := range []string{"M6-04.concurrent_same_state", "M6-04.concurrent_input_visible"} {
			if id == "M6-04.concurrent_input_visible" {
				direction = oppositeSwipe(direction)
			}
			for i := 1; i <= viewers; i++ {
				scenario := fmt.Sprintf("M6-04 concurrent viewer %d of %d", i, viewers)
				if len(setup) == 0 || setup[0].Scenario != scenario || !match(id, "swipe "+direction) {
					return "", "", fmt.Errorf("inconsistent %s for viewer %d", id, i)
				}
			}
		}
	}
	if len(setup) != 0 {
		return "", "", fmt.Errorf("unexpected checkpoint setup assertion %s", setup[0].ID)
	}
	return direction, button, nil
}

const (
	existingCheckpointCleanup  = "existing deletion has a matching checkpoint cleanup receipt"
	requestedCheckpointCleanup = "retained checkpoint retired with artifacts removed"
)

const guestBootPattern = `[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`

var initialBinding = regexp.MustCompile(`^(` + guestBootPattern + `) [0-9a-f]{64}$`)
var resumeIncarnation = regexp.MustCompile(`^boot (` + guestBootPattern + `) container_epoch [0-9a-f]{64} agent_match=true profile_match=true$`)

// checkSequence checks the evidence shared by live and archived reports.
func (r *Report) checkSequence(operations []string, frames []float64, minimumDwell float64) error {
	if len(r.Skipped) != 0 {
		return fmt.Errorf("acceptance step skipped")
	}
	if len(frames) != len(r.Cycles) {
		return fmt.Errorf("expected one frame time per cycle")
	}
	scanPosition := make(map[string]int, len(operations))
	for i, op := range operations {
		if !operationID.MatchString(op) || scanPosition[op] != 0 {
			return fmt.Errorf("invalid or duplicate teardown operation")
		}
		scanPosition[op] = i + 1
	}
	// Polling can observe additional operations. Require the three setup
	// runtimes in order before the first resume, without assuming adjacency.
	previous := 0
	for _, key := range []string{"source_create_operation_id", "fork_restore_operation_id", "cold_restart_operation_id"} {
		position := scanPosition[r.Identity[key]]
		if position <= previous {
			return fmt.Errorf("missing or out-of-order setup operation %s", key)
		}
		previous = position
	}
	steps := []string{"suspend", "resume", "binder_display_ready", "same_incarnation", "adb_loopback_only", "clock", "display", "app_state", "input_after_resume", "collect"}
	// The driver records elapsed time synchronously. Equal timestamps are
	// possible at the clock's resolution. Setup and teardown have no cycle
	// number, but a checkpoint step must never be skipped as setup or teardown.
	duration := r.FinishedAt.Sub(r.StartedAt).Seconds()
	elapsed := 0.0
	var initialBoot, coldBoot string
	for _, a := range r.Assertions {
		if math.IsNaN(a.AtSecond) || a.AtSecond < elapsed || a.AtSecond > duration {
			return fmt.Errorf("invalid assertion time for %s at cycle %d", a.ID, a.Cycle)
		}
		elapsed = a.AtSecond
		switch a.ID {
		case "M6-01.binding_matches_node":
			match := initialBinding.FindStringSubmatch(a.Observed)
			if a.Cycle != 0 || !a.Passed || match == nil || initialBoot != "" {
				return fmt.Errorf("invalid initial boot assertion")
			}
			initialBoot = match[1]
		case "M6-02.apk_upload":
			if initialBoot == "" {
				return fmt.Errorf("probe observed before initial boot binding")
			}
		case "M0-10.cold_new_boot":
			if a.Cycle != 0 || !a.Passed || initialBoot == "" || a.Observed == "" || a.Observed == initialBoot || coldBoot != "" {
				return fmt.Errorf("invalid cold boot assertion")
			}
			coldBoot = a.Observed
		}
		if a.Cycle != 0 && coldBoot == "" {
			return fmt.Errorf("missing cold boot before checkpoints")
		}
		if step, ok := strings.CutPrefix(a.ID, "M0-10."); ok && a.Cycle == 0 && slices.Contains(steps, step) {
			return fmt.Errorf("missing cycle number for %s", a.ID)
		}
	}
	direction, button, err := r.checkpointBaseline(coldBoot)
	if err != nil {
		return err
	}
	finalSteps := []string{"teardown.checkpoint_delete", "teardown.deleted", "teardown.leaks"}
	seen := map[string]bool{}
	cursor := 0
	// A warm resume preserves the cold boot and the first observed
	// container epoch. Check the recorded observations even on a pass.
	observations := map[string]string{
		"suspend":              "suspended",
		"resume":               "running warm=true",
		"binder_display_ready": "ready " + coldBoot,
		"adb_loopback_only":    "",
		"display":              "720x1280",
		"collect":              "retired",
	}
	runtimes := make(map[string]bool, len(r.Cycles)+1)
	earliestEnd := 0.0
	for i, c := range r.Cycles {
		if c.Cycle != i+1 || !operationID.MatchString(c.CheckpointID) || seen[c.CheckpointID] || !c.Passed || len(c.Failures) != 0 || c.ClockSkewMS == nil {
			return fmt.Errorf("incomplete or repeated evidence at cycle %d", i+1)
		}
		if !evidenceDigest.MatchString(c.SourceRuntimeSHA256) || !evidenceDigest.MatchString(c.ResumeRuntimeSHA256) ||
			(i > 0 && c.SourceRuntimeSHA256 != r.Cycles[i-1].ResumeRuntimeSHA256) {
			return fmt.Errorf("unbound source or resume runtime at cycle %d", c.Cycle)
		}
		runtimes[c.SourceRuntimeSHA256] = true
		if runtimes[c.ResumeRuntimeSHA256] {
			return fmt.Errorf("repeated resume runtime at cycle %d", c.Cycle)
		}
		runtimes[c.ResumeRuntimeSHA256] = true
		runtime := MachineRef{ID: r.Identity["machine_id"], OperationID: r.Identity["source_create_operation_id"], CurrentOperationID: c.ResumeOperationID}
		if c.ClockSample == nil || runtime.ID == "" || !c.ClockSample.validFor(runtime) {
			return fmt.Errorf("invalid clock sample at cycle %d", c.Cycle)
		}
		// The same node brackets each guest read synchronously. A later
		// cycle includes another suspend and dwell before its clock probe.
		// Overlap or a backwards host clock makes the ordering unprovable.
		if i > 0 && c.ClockSample.HostBeforeUnixM <= r.Cycles[i-1].ClockSample.HostAfterUnixM {
			return fmt.Errorf("clock sample did not advance at cycle %d", c.Cycle)
		}
		if skew, within := c.ClockSample.compare(r.ClockToleranceMS); !within || skew != *c.ClockSkewMS {
			return fmt.Errorf("inconsistent clock evidence at cycle %d", c.Cycle)
		}
		seen[c.CheckpointID] = true
		// Every warm resume creates a distinct runtime. Each must be
		// included in the operation list echoed by the final leak scan.
		if scanPosition[c.ResumeOperationID] <= previous {
			return fmt.Errorf("missing or out-of-order resume operation at cycle %d", c.Cycle)
		}
		previous = scanPosition[c.ResumeOperationID]
		// All phases are sequential. Resume-to-frame overlaps verification,
		// so it bounds the total separately instead of being added twice.
		// Allow one nanosecond per cycle for conversion to float seconds.
		if frames[i] < c.ResumeSeconds {
			return fmt.Errorf("frame before resume at cycle %d", i+1)
		}
		active := max(c.ResumeSeconds+c.VerifySeconds, frames[i])
		if c.DwellSeconds <= 0 || math.IsNaN(c.DwellSeconds) || c.DwellSeconds < minimumDwell ||
			c.SuspendSeconds <= 0 || c.ResumeSeconds <= 0 || c.VerifySeconds <= 0 || math.IsNaN(c.VerifySeconds) ||
			(i == 0 && c.CollectSeconds != 0) || (i > 0 && c.CollectSeconds <= 0) ||
			c.TotalSeconds+1e-9 < c.SuspendSeconds+c.DwellSeconds+active+c.CollectSeconds {
			return fmt.Errorf("inconsistent total duration at cycle %d", i+1)
		}
		var suspendedAt, readyAt float64
		for _, step := range steps {
			if step == "collect" && i == 0 {
				continue
			}
			for cursor < len(r.Assertions) && r.Assertions[cursor].Cycle == 0 {
				if r.Assertions[cursor].ID == "teardown.stop" || slices.Contains(finalSteps, r.Assertions[cursor].ID) {
					return fmt.Errorf("premature teardown assertion at cycle %d", c.Cycle)
				}
				cursor++
			}
			if cursor == len(r.Assertions) || r.Assertions[cursor].Cycle != c.Cycle || r.Assertions[cursor].ID != "M0-10."+step {
				return fmt.Errorf("expected %s at cycle %d", step, c.Cycle)
			}
			a := r.Assertions[cursor]
			if step == "same_incarnation" && i == 0 {
				match := resumeIncarnation.FindStringSubmatch(a.Observed)
				if match == nil || match[1] != coldBoot {
					return fmt.Errorf("inconsistent first resume incarnation")
				}
				observations[step] = a.Observed
			}
			if want, ok := observations[step]; ok && (!a.Passed || a.Observed != want) {
				return fmt.Errorf("inconsistent %s observation at cycle %d", step, c.Cycle)
			}
			if step == "input_after_resume" {
				direction = oppositeSwipe(direction)
			}
			if step == "app_state" || step == "input_after_resume" {
				if !a.Passed || a.Observed != "swipe "+direction+" button "+button {
					return fmt.Errorf("inconsistent %s probe state at cycle %d", step, c.Cycle)
				}
			}
			switch step {
			case "suspend":
				// The timer starts after setup or the preceding cycle. Carry
				// the earliest possible end forward so adjacent cycles cannot
				// both spend the same interval between assertions.
				if cursor == 0 {
					return fmt.Errorf("missing setup before cycle %d", c.Cycle)
				}
				earliestEnd = max(earliestEnd, r.Assertions[cursor-1].AtSecond) + c.TotalSeconds
				suspendedAt = a.AtSecond
			case "resume":
				// The assertions enclose the entire measured sleep, but the
				// resume assertion precedes the end of the resume timer.
				// Verification and collection both follow the assertion.
				gap := a.AtSecond - suspendedAt
				if gap <= 0 || gap+1e-9 < c.DwellSeconds || gap+c.VerifySeconds+c.CollectSeconds > c.TotalSeconds+1e-9 {
					return fmt.Errorf("inconsistent suspend-to-resume interval at cycle %d", c.Cycle)
				}
			case "binder_display_ready":
				readyAt = a.AtSecond
				// Readiness follows the end of the resume timer. The resume
				// assertion itself can occur before the timer stops.
				if readyAt-suspendedAt+1e-9 < c.DwellSeconds+c.ResumeSeconds {
					return fmt.Errorf("readiness before resume completed at cycle %d", c.Cycle)
				}
			case "display":
				// Resume timing ends before readiness. Only after the
				// initial display frame does waitScreen read the settled
				// probe frame used for resume-to-frame latency.
				if frames[i]+1e-9 < c.ResumeSeconds+(a.AtSecond-readyAt) {
					return fmt.Errorf("restored frame predates display at cycle %d", c.Cycle)
				}
			case "app_state":
				if a.AtSecond-suspendedAt+1e-9 < c.DwellSeconds+frames[i] {
					return fmt.Errorf("frame after app state assertion at cycle %d", c.Cycle)
				}
			case "input_after_resume", "collect":
				// The verification timer starts before readiness and ends
				// after input. Collection runs outside that timer.
				if step == "input_after_resume" && a.AtSecond-readyAt > c.VerifySeconds+1e-9 {
					return fmt.Errorf("verification shorter than readiness-to-input interval at cycle %d", c.Cycle)
				}
				// Dwell, resume and verification all finish before collection
				// starts. The collect assertion precedes the end of its timer.
				if step == "collect" && a.AtSecond-suspendedAt+1e-9 < c.DwellSeconds+c.ResumeSeconds+c.VerifySeconds {
					return fmt.Errorf("collection before verification completed at cycle %d", c.Cycle)
				}
				if a.AtSecond-suspendedAt > c.TotalSeconds+1e-9 {
					return fmt.Errorf("%s outside cycle %d", step, c.Cycle)
				}
			case "clock":
				if !a.Passed || a.Expected != fmt.Sprintf("guest realtime within %dms of host after resume", r.ClockToleranceMS) ||
					a.Observed != fmt.Sprintf("skew %dms", *c.ClockSkewMS) {
					return fmt.Errorf("inconsistent clock assertion at cycle %d", c.Cycle)
				}
			}
			cursor++
		}
		// The final assertion is inside this cycle. The next assertion
		// (including teardown) is outside it.
		earliestEnd = max(earliestEnd, r.Assertions[cursor-1].AtSecond)
		if cursor == len(r.Assertions) || earliestEnd > r.Assertions[cursor].AtSecond+float64(i+1)*1e-9 {
			return fmt.Errorf("cycle %d exceeds its assertion window", c.Cycle)
		}
	}
	next := 0
	stopped := false
	deletion := "deleted"
	for _, a := range r.Assertions[cursor:] {
		if a.Cycle != 0 {
			return fmt.Errorf("unexpected extra assertion at cycle %d", a.Cycle)
		}
		if a.ID == "teardown.stop" {
			if stopped || next != 0 || !a.Passed || a.Observed != "stopped" {
				return fmt.Errorf("inconsistent source stop")
			}
			stopped = true
			continue
		}
		if !slices.Contains(finalSteps, a.ID) {
			continue
		}
		if next == len(finalSteps) || a.ID != finalSteps[next] || !a.Passed {
			return fmt.Errorf("invalid or out-of-order %s assertion", a.ID)
		}
		switch a.ID {
		case "teardown.checkpoint_delete":
			if a.Expected == existingCheckpointCleanup && !stopped {
				deletion = "already deleted"
			} else if a.Expected != requestedCheckpointCleanup {
				return fmt.Errorf("inconsistent checkpoint cleanup path")
			}
			if a.Observed != "retired" {
				return fmt.Errorf("inconsistent checkpoint retirement")
			}
		case "teardown.deleted":
			if a.Observed != deletion {
				return fmt.Errorf("inconsistent source deletion")
			}
		case "teardown.leaks":
			// The archived observer echo includes transient runtimes that
			// cannot be reconstructed from the successful cycles alone.
			clean := Leaks{
				Version: 1, Verb: "leaks", Operations: operations,
				LiveProcesses: []string{}, WorkPaths: []string{}, Cgroups: []string{},
				Namespaces: []string{}, HostADBListens: []string{},
			}
			if a.Observed != fmt.Sprintf("%+v", clean) {
				return fmt.Errorf("inconsistent teardown leak scan")
			}
		}
		next++
	}
	if next != len(finalSteps) {
		return fmt.Errorf("missing %s assertion", finalSteps[next])
	}
	return nil
}
