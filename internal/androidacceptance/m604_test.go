package androidacceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// statusBar and navBar are the system bars around the fake durable screen,
// so the locator is exercised with the activity offset from the frame edge.
const statusBar, navBar = 40, 48

// renderDurable draws AC durable screen v1 exactly as the fixtures' onDraw
// does, inside system bars, with a dark label block in the last band.
func renderDurable(width, height, top, bottom int, pkg, state string, bits int) []byte {
	pix := make([]byte, width*height*4)
	fill := func(x0, y0, x1, y1 int, c [3]int) {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				i := (y*width + x) * 4
				pix[i], pix[i+1], pix[i+2], pix[i+3] = byte(c[0]), byte(c[1]), byte(c[2]), 255
			}
		}
	}
	fill(0, 0, width, top, [3]int{30, 30, 30})
	fill(0, height-bottom, width, height, [3]int{0, 0, 0})
	h := height - top - bottom
	band := h / 4
	id := DurableFixtures[pkg]
	fill(0, top, width, top+band, id)
	fill(0, top+band, width, top+2*band, durableStates[state])
	for i := 0; i < 16; i++ {
		c := bitOff
		if bits>>(15-i)&1 == 1 {
			c = bitOn
		}
		fill(i*width/16, top+2*band, (i+1)*width/16, top+3*band, c)
	}
	fill(0, top+3*band, width, top+h, id)
	fill(width/2-200, top+h-40, width/2+200, top+h-16, [3]int{0, 0, 0})
	return pix
}

func TestDurableCheckGoldenVectors(t *testing.T) {
	// The fixtures' JVM tests assert the same values.
	for _, c := range []struct {
		pkg        string
		generation int
		check      int
	}{{"com.agentscloud.kotlindurable", 1, 32}, {"com.agentscloud.kotlindurable", 2, 231}, {"com.agentscloud.jnidurable", 1, 220}, {"com.agentscloud.jnidurable", 2, 115}} {
		if got := DurableCheck(c.pkg, c.generation); got != c.check {
			t.Errorf("%s %d: check %d, want %d", c.pkg, c.generation, got, c.check)
		}
	}
	if e := DurableExpect("com.agentscloud.jnidurable", 0); e.State != DurableNone || e.Generation != 0 || e.Check != 0 {
		t.Fatal(e)
	}
}

// Same compares every record field the screen shows and ignores tap geometry.
func TestDurableScreenSameComparesRecordNotGeometry(t *testing.T) {
	want := DurableExpect("com.agentscloud.kotlindurable", 1)
	if got := (DurableScreen{Package: want.Package, State: want.State, Generation: 1, Check: want.Check, WriteX: 1, WriteY: 2}); !got.Same(want) {
		t.Fatalf("%v differs from %v", got, want)
	}
	other := DurableExpect("com.agentscloud.jnidurable", 1)
	for name, got := range map[string]DurableScreen{
		"check":      {Package: want.Package, State: want.State, Generation: 1, Check: want.Check ^ 1},
		"package":    {Package: other.Package, State: want.State, Generation: 1, Check: want.Check},
		"state":      {Package: want.Package, State: DurableBad, Generation: 1, Check: want.Check},
		"generation": {Package: want.Package, State: want.State, Generation: 2, Check: want.Check},
	} {
		if got.Same(want) {
			t.Errorf("a screen with another %s matched %v", name, want)
		}
	}
}

func TestLocateDurableReadsStateAndBits(t *testing.T) {
	for _, c := range []struct {
		pkg, state  string
		bits        int
		top, bottom int
	}{
		{"com.agentscloud.kotlindurable", DurableOK, 1<<8 | 32, statusBar, navBar},
		{"com.agentscloud.jnidurable", DurableOK, 0xffff, 0, 0},
		{"com.agentscloud.jnidurable", DurableNone, 0, 63, 0},
		{"com.agentscloud.kotlindurable", DurableBad, 0x8001, 0, 96},
	} {
		f := &Frame{Width: 720, Height: 1280, Pix: renderDurable(720, 1280, c.top, c.bottom, c.pkg, c.state, c.bits)}
		s, e := LocateDurable(f)
		band := (1280 - c.top - c.bottom) / 4
		if e != nil || s.Package != c.pkg || s.State != c.state || s.Generation != c.bits>>8 || s.Check != c.bits&0xff || s.WriteX != 360 || s.WriteY != c.top+band/2 {
			t.Fatalf("%+v: %+v %v", c, s, e)
		}
	}
}

func TestLocateDurableRefusesOtherScreens(t *testing.T) {
	good := func() *Frame {
		return &Frame{Width: 720, Height: 1280, Pix: renderDurable(720, 1280, statusBar, navBar, "com.agentscloud.kotlindurable", DurableOK, 0x0120)}
	}
	set := func(f *Frame, x0, y0, x1, y1 int, c [3]int) *Frame {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				i := (y*f.Width + x) * 4
				f.Pix[i], f.Pix[i+1], f.Pix[i+2] = byte(c[0]), byte(c[1]), byte(c[2])
			}
		}
		return f
	}
	band := (1280 - statusBar - navBar) / 4
	probe := (&fakeViewer{w: newWorld(), f: &fakeMachine{app: &appState{launched: true, swipe: SwipeNone}}, width: 720, height: 1280})
	probeFrame, _ := probe.Frame(context.Background())
	for name, f := range map[string]*Frame{
		"probe screen":          probeFrame,
		"small frame":           {Width: 32, Height: 32, Pix: make([]byte, 32*32*4)},
		"unknown state colour":  set(good(), 0, statusBar+band, 720, statusBar+2*band, [3]int{1, 2, 3}),
		"short state band":      set(good(), 0, statusBar+band+band/2, 720, statusBar+2*band, bitOff),
		"unreadable bit":        set(good(), 3*720/16, statusBar+2*band, 4*720/16, statusBar+3*band, [3]int{128, 128, 128}),
		"bits band not closed":  set(good(), 0, statusBar+3*band, 720, 1280-navBar, [3]int{245, 248, 252}),
		"tiny bands":            {Width: 720, Height: 1280, Pix: renderDurable(720, 1280, 0, 1280-200, "com.agentscloud.jnidurable", DurableOK, 1)},
		"identity to the edge":  set(good(), 0, 0, 720, 1280, DurableFixtures["com.agentscloud.jnidurable"]),
		"left column only":      set(good(), 360, statusBar, 720, statusBar+band, [3]int{245, 248, 252}),
		"state band to the end": set(good(), 0, statusBar+band, 720, 1280, durableStates[DurableOK]),
	} {
		if s, e := LocateDurable(f); e == nil {
			t.Errorf("%s located as %+v", name, s)
		}
	}
}

var m604APKs = []struct{ name, pkg, kind string }{
	{"kotlin-durable", "com.agentscloud.kotlindurable", AppDurable},
	{"jni-durable", "com.agentscloud.jnidurable", AppDurable},
	{"arm-only", "com.agentscloud.armonly", AppABIRefused},
}

const m604Swipes, m604Viewers = 3, 2

func m604Config(w *world) *M604 {
	m := &M604{AppSet: "proposed", GraphicsSwipes: m604Swipes, ConcurrentViewers: m604Viewers}
	for _, a := range m604APKs {
		apk := []byte(a.name + " apk bytes")
		sum := sha256.Sum256(apk)
		m.Apps = append(m.Apps, App{Name: a.name, Package: a.pkg, Kind: a.kind, APK: apk, APKSHA256: hex.EncodeToString(sum[:])})
		w.apks[hex.EncodeToString(sum[:])] = fakeAPK{pkg: a.pkg, refused: a.kind == AppABIRefused}
	}
	w.viewerLimit = m604Viewers
	return m
}

func runM604(t *testing.T, faults map[string]int, cycles int) (*Report, *world) {
	t.Helper()
	w := newWorld()
	for k, v := range faults {
		w.faults[k] = v
	}
	d := driver(w, cycles)
	d.Config.M604 = m604Config(w)
	return d.Run(context.Background()), w
}

func TestM604PassingRunInstallsAppSetProvesDurableDataAndProfiles(t *testing.T) {
	r, w := runM604(t, nil, 2)
	if !r.Passed || len(r.Failures) != 0 || len(r.Skipped) != 0 {
		t.Fatalf("expected pass, failures: %v skipped: %v", r.Failures, r.Skipped)
	}
	if slices.Contains(r.TrackerTasks, "M0-10") {
		t.Fatalf("two-cycle sample run claimed M0-10: %v", r.TrackerTasks)
	}
	if !slices.Contains(r.TrackerTasks, "M6-04") || r.Identity["app_set"] != "proposed" || !strings.HasPrefix(r.Identity["app_arm-only"], "abi_refused com.agentscloud.armonly ") || r.Identity["concurrent_viewers"] != "2" {
		t.Fatalf("tasks %v identity %v", r.TrackerTasks, r.Identity)
	}
	passed := map[string]int{}
	for _, a := range r.Assertions {
		if a.Passed {
			passed[a.ID]++
		}
	}
	for _, id := range []string{"M6-02.apk_upload", "M6-04.app.kotlin-durable.apk_upload", "M6-04.app.jni-durable.apk_upload", "M6-04.app.arm-only.apk_upload",
		"M6-04.app.kotlin-durable.durable_write", "M6-04.app.jni-durable.fresh_record", "M6-04.app.arm-only.abi_refused", "M6-04.app.arm-only.not_installed",
		"M6-04.fork.kotlin-durable.durable_retained", "M6-04.fork.jni-durable.durable_retained",
		"M6-04.fork.kotlin-durable.durable_write", "M6-04.fork.jni-durable.durable_write", "M6-04.cold.kotlin-durable.durable_retained", "M6-04.cold.jni-durable.durable_retained",
		"M6-04.resumed.kotlin-durable.durable_retained", "M6-04.resumed.jni-durable.durable_retained",
		"M6-04.graphics_script", "M6-04.graphics_cpu", "M6-04.concurrent_limit_refused", "M0-10.cold.swipe_right"} {
		if passed[id] != 1 {
			t.Errorf("assertion %s passed %d times", id, passed[id])
		}
	}
	// Every resume, including the first after the graphics and concurrent
	// steps changed the probe state, shows the state those steps left.
	if passed["M0-10.app_state"] != len(r.Cycles) || len(r.Cycles) != 2 {
		t.Errorf("M0-10.app_state passed %d times over %d cycles", passed["M0-10.app_state"], len(r.Cycles))
	}
	for _, id := range []string{"M6-04.concurrent_open", "M6-04.concurrent_same_state", "M6-04.concurrent_input_visible"} {
		if passed[id] != m604Viewers {
			t.Errorf("assertion %s passed %d times, want one per viewer", id, passed[id])
		}
	}
	metrics := map[string]Measurement{}
	for _, m := range r.Measurements {
		metrics[m.Metric] = m
	}
	// The fake applies a swipe at once and each frame read takes frameRead:
	// latency is the first matching frame (one read), never the confirming
	// second read or a poll sleep; every interval is one read.
	swipe, interval := metrics["graphics_swipe_to_frame"], metrics["graphics_frame_interval"]
	if swipe.Samples != m604Swipes || swipe.Max != frameRead.Seconds() || interval.Samples != m604Swipes || interval.Max != frameRead.Seconds() || metrics["graphics_node_cpu_cores"].Samples != 1 || metrics["graphics_node_cpu_cores"].Max != 0.25 {
		t.Fatalf("graphics metrics %+v", metrics)
	}
	for _, shot := range []string{"app-kotlin-durable-fresh", "app-kotlin-durable-written", "app-jni-durable-fork", "app-jni-durable-cold", "app-jni-durable-advanced", "app-kotlin-durable-advanced", "app-kotlin-durable-resumed", "app-jni-durable-resumed"} {
		if r.Screenshots[shot] == "" || w.evidence["screenshots/"+shot+".png"] == nil {
			t.Errorf("screenshot %s missing", shot)
		}
	}
	// The ARM-only package never reached the device; durable data was
	// written once on the source and survived both cold and warm restarts.
	for _, f := range w.machines {
		if f.packages["com.agentscloud.armonly"] {
			t.Fatal("ARM-only package installed")
		}
		if f.resumes > 0 {
			for _, app := range m604APKs[:2] {
				if f.data[app.pkg] != 1 {
					t.Errorf("%s: final readback changed source generation to %d", app.name, f.data[app.pkg])
				}
			}
		}
	}
	for _, app := range m604APKs[:2] {
		label := "app-" + app.name
		if r.Screenshots[label+"-written"] != r.Screenshots[label+"-resumed"] ||
			r.Screenshots[label+"-written"] != r.Screenshots[label+"-cold"] || r.Screenshots[label+"-written"] != r.Screenshots[label+"-fork"] || r.Screenshots[label+"-written"] == r.Screenshots[label+"-advanced"] {
			t.Errorf("%s: expected a distinct fork write and unchanged source record", app.name)
		}
	}
	if w.openViewers != 0 {
		t.Fatalf("%d viewers left open", w.openViewers)
	}
	md := r.Markdown()
	for _, want := range []string{"graphics_node_cpu_cores", "M6-04.app.arm-only.abi_refused", "app_set: `proposed`"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestM604PacedSwipeMeasurementWindows(t *testing.T) {
	r, w := runM604(t, map[string]int{"paced_swipe": -1}, 2)
	if !r.Passed || w.openViewers != 0 {
		t.Fatalf("failures %v viewers %d", r.Failures, w.openViewers)
	}
	metrics := map[string]Measurement{}
	for _, m := range r.Measurements {
		metrics[m.Metric] = m
	}
	// The first read shows the new colour and the second confirms it.
	// Only reads within one gesture belong to the same cadence sample.
	for _, tc := range []struct {
		name    string
		count   int
		seconds float64
	}{
		{"graphics_swipe_to_frame", m604Swipes, (pacedSwipe + frameRead).Seconds()},
		{"graphics_frame_interval", m604Swipes, frameRead.Seconds()},
		{"concurrent_swipe_to_all_confirmed", 1, (pacedSwipe + 2*m604Viewers*frameRead).Seconds()},
	} {
		m := metrics[tc.name]
		if m.Samples != tc.count || m.Unit != "s" || m.Min != tc.seconds || m.Max != tc.seconds || m.P95 != nil {
			t.Errorf("%s measured %+v", tc.name, m)
		}
	}
	// Only the solo reads count, even when the paced drag takes longer
	// than a frame and the subsequent concurrent script also succeeds.
	if len(r.GraphicsWindows) != m604Swipes {
		t.Fatalf("unexpected viewer windows: %+v", r.GraphicsWindows)
	}
	for i, got := range r.GraphicsWindows {
		want := GraphicsWindow{Swipe: i + 1, Frames: 2, ElapsedSeconds: frameRead.Seconds(), ViewerFPS: 1 / frameRead.Seconds()}
		if got != want {
			t.Fatalf("viewer window %+v, want %+v", got, want)
		}
	}
	wall := m604Swipes * (pacedSwipe + 2*frameRead)
	for _, a := range r.Assertions {
		if a.ID == "M6-04.graphics_cpu" {
			if !strings.HasSuffix(a.Observed, fmt.Sprintf("over %dns", wall.Nanoseconds())) {
				t.Errorf("CPU window includes setup or excludes work: %s", a.Observed)
			}
			return
		}
	}
	t.Fatal("missing graphics CPU observation")
}

func TestM604InvalidSwipeFrameTimes(t *testing.T) {
	w := newWorld()
	v := &fakeViewer{w: w, f: &fakeMachine{app: &appState{launched: true, swipe: SwipeLeft}}, width: 720, height: 1280}
	f, err := v.Frame(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s, err := LocateProbe(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		offset, timeout time.Duration
		want            string
	}{
		{"stale first frame", 2 * frameRead, time.Second, "receipt time"},
		{"future first frame", -time.Nanosecond, time.Second, "receipt time"},
		{"late confirmation", 0, 2*frameRead - time.Nanosecond, "deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := driver(w, 2)
			d.r = &Report{}
			d.Config.UITimeout = tc.timeout
			d.Now = func() time.Time { return w.now.Add(tc.offset) }
			_, _, err := d.graphicsSwipe(t.Context(), v, s.Swipe, s.ButtonSHA256, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(d.r.samples) != 0 {
				t.Fatalf("invalid frame timing: %v samples %v", err, d.r.samples)
			}
		})
	}
}

func TestM604StepsAbsentWithoutConfig(t *testing.T) {
	requireNoM604Evidence(t, run(t, nil, 2))
}

func requireNoM604Evidence(t *testing.T, r *Report) {
	t.Helper()
	if appSet, present := r.Identity["app_set"]; present || slices.Contains(r.TrackerTasks, "M6-04") {
		t.Fatalf("unexpected sample evidence without M6-04 config: tasks=%v app_set=%q", r.TrackerTasks, appSet)
	}
	for _, a := range r.Assertions {
		if strings.HasPrefix(a.ID, "M6-04.") {
			t.Fatalf("M6-04 assertion %s without an app set", a.ID)
		}
	}
}

// m604FailureCases maps each M6-04 assertion to a fault that must fail it.
func m604FailureCases() []struct {
	id     string
	faults map[string]int
} {
	type c = struct {
		id     string
		faults map[string]int
	}
	cases := []c{
		{"M6-04.app.arm-only.apk_upload", map[string]int{"upload:agents-cloud-acceptance-arm-only.apk": -1}},
		{"M6-04.app.arm-only.abi_refused", map[string]int{"abi_untyped": -1}},
		{"M6-04.app.arm-only.abi_refused", map[string]int{"abi_stderr": -1}},
		{"M6-04.app.arm-only.abi_refused", map[string]int{"abi_foreign": -1}},
		{"M6-04.app.arm-only.abi_refused", map[string]int{"abi_installed": -1}},
		{"M6-04.app.arm-only.not_installed", map[string]int{"abi_installed": -1}},
		{"M6-04.graphics_viewer", map[string]int{"viewer_at:" + ProbePackage + ":restart": 2}},
		{"M6-04.graphics_probe_visible", map[string]int{"blank_viewer_at:" + ProbePackage + ":restart": 2}},
		{"M6-04.graphics_probe_visible", map[string]int{"stale_viewer_at:" + ProbePackage + ":restart": 2}},
		{"M6-04.graphics_script", map[string]int{"swipe_at:restart": 3}},
		{"M6-04.graphics_script", map[string]int{"swipe_taps_at:restart": 3}},
		{"M6-04.concurrent_input_visible", map[string]int{"swipe_taps_at:restart": 3 + m604Swipes}},
		{"M6-04.graphics_cpu", map[string]int{"cpu": 1}},
		{"M6-04.graphics_cpu", map[string]int{"cpu": 2}},
		{"M6-04.graphics_cpu", map[string]int{"cpu_cgroup": 2}},
		{"M6-04.graphics_cpu", map[string]int{"cpu_envelope": 1}},
		{"M6-04.graphics_cpu", map[string]int{"cpu_envelope": 2}},
		{"M6-04.concurrent_open", map[string]int{"viewer_at:" + ProbePackage + ":restart": 4}},
		{"M6-04.concurrent_same_state", map[string]int{"concurrent_blank": -1}},
		{"M6-04.concurrent_same_state", map[string]int{"concurrent_stale": -1}},
		{"M6-04.concurrent_input_visible", map[string]int{"concurrent_frozen": -1}},
		{"M6-04.concurrent_input_visible", map[string]int{"swipe_at:restart": 3 + m604Swipes}},
		{"M6-04.concurrent_limit_refused", map[string]int{"viewer_limit_absent": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_untyped": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_wrong_status": -1}},
		{"M6-04.app.arm-only.apk_upload", map[string]int{"changed_transfer:agents-cloud-acceptance-arm-only.apk": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_scope_": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_scope_project": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_scope_global": -1}},
		{"M6-04.concurrent_limit_refused", map[string]int{"limit_rate": -1}},
	}
	for _, a := range m604APKs[:2] {
		p := "M6-04.app." + a.name
		cases = append(cases,
			c{p + ".apk_upload", map[string]int{"upload:agents-cloud-acceptance-" + a.name + ".apk": -1}},
			c{p + ".apk_install", map[string]int{"install_hash:" + a.pkg: -1}},
			c{p + ".apk_install", map[string]int{"install_pkg:" + a.pkg: -1}},
			c{p + ".list", map[string]int{"list_missing:" + a.pkg: -1}},
			c{p + ".launch", map[string]int{"launch:" + a.pkg: -1}},
			c{p + ".viewer", map[string]int{"viewer_at:" + a.pkg + ":cold": 1}},
			c{p + ".fresh_record", map[string]int{"durable_bad:" + a.pkg: -1}},
			c{p + ".screenshot", map[string]int{"evidence:screenshots/app-" + a.name + "-fresh.png": -1}},
			c{p + ".screenshot", map[string]int{"evidence:screenshots/app-" + a.name + "-written.png": -1}},
			c{p + ".durable_write", map[string]int{"durable_write_lost:" + a.pkg: -1}},
			c{"M6-04.fork." + a.name + ".durable_write", map[string]int{"fork_write_lost:" + a.pkg: -1}},
			c{"M6-04.fork." + a.name + ".durable_write", map[string]int{"bad_then_ok:" + a.pkg: -1}},
			c{"M6-04.fork." + a.name + ".durable_write", map[string]int{"single_bad:" + a.pkg: 1}},
			c{"M6-04.fork." + a.name + ".screenshot", map[string]int{"evidence:screenshots/app-" + a.name + "-advanced.png": -1}},
			c{"M6-04.cold." + a.name + ".durable_retained", map[string]int{"fork_data_shared": -1}},
		)
		resumed := "M6-04.resumed." + a.name
		cases = append(cases,
			c{resumed + ".launch", map[string]int{"launch_at:" + a.pkg + ":resume": -1}},
			c{resumed + ".viewer", map[string]int{"viewer_at:" + a.pkg + ":resume": 1}},
			c{resumed + ".durable_retained", map[string]int{"resume_data_lost:" + a.pkg: 2}},
			c{resumed + ".durable_retained", map[string]int{"resume_data_changed:" + a.pkg: 2}},
			c{resumed + ".screenshot", map[string]int{"evidence:screenshots/app-" + a.name + "-resumed.png": -1}},
		)
		for _, phase := range []struct{ name, machine, lost string }{{"fork", "fork", "fork_data_lost"}, {"cold", "restart", "cold_data_lost"}} {
			q := "M6-04." + phase.name + "." + a.name
			cases = append(cases,
				c{q + ".launch", map[string]int{"launch_at:" + a.pkg + ":" + phase.machine: -1}},
				c{q + ".viewer", map[string]int{"viewer_at:" + a.pkg + ":" + phase.machine: 1}},
				c{q + ".durable_retained", map[string]int{phase.lost: -1}},
				c{q + ".screenshot", map[string]int{"evidence:screenshots/app-" + a.name + "-" + phase.name + ".png": -1}},
			)
		}
	}
	return cases
}

func TestM604EveryAssertionFailsClosed(t *testing.T) {
	for _, c := range m604FailureCases() {
		t.Run(c.id+fmt.Sprint(c.faults), func(t *testing.T) {
			parallelSimulation(t)
			r, w := runM604(t, c.faults, 2)
			if r.Passed {
				t.Fatalf("run passed despite fault %v", c.faults)
			}
			if !failedIDs(r)[c.id] || !strings.Contains(strings.Join(r.Failures, "\n"), c.id) {
				t.Fatalf("assertion %s not failed; failures: %v", c.id, r.Failures)
			}
			if strings.HasPrefix(c.id, "M6-04.resumed.") {
				if len(r.Cycles) != 2 || !r.Cycles[0].Passed || !r.Cycles[1].Passed || w.openViewers != 0 {
					t.Fatalf("readback failure disrupted cycle evidence or viewer cleanup: %+v, viewers=%d", r.Cycles, w.openViewers)
				}
			}
			if r.Teardown["passed"] != true {
				t.Fatalf("teardown after %s: %v failures=%v", c.id, r.Teardown, r.Failures)
			}
			for _, f := range w.machines {
				if f.m.ObservedState != "deleted" {
					t.Fatalf("machine %s left %s", f.m.ID, f.m.ObservedState)
				}
			}
		})
	}
}

func TestM604EveryAssertionHasAFailureCase(t *testing.T) {
	r, _ := runM604(t, nil, 2)
	covered := map[string]bool{"config": true}
	for _, c := range failureCases {
		covered[c.id] = true
	}
	for _, c := range m604FailureCases() {
		covered[c.id] = true
	}
	var missing []string
	for _, a := range r.Assertions {
		if !covered[a.ID] && !covered[strings.Replace(a.ID, "M0-10.cold.", "M6-02.input.", 1)] {
			missing = append(missing, a.ID)
		}
	}
	sort.Strings(missing)
	if len(slices.Compact(missing)) > 0 {
		t.Fatalf("assertions without a fail-path case: %v", slices.Compact(missing))
	}
}

// Findings on the fork or after cold restart, and an ABI refusal finding, are
// recorded without skipping the profile, viewer and cycle steps.
func TestM604IndependentFindingsDoNotSkipLaterSteps(t *testing.T) {
	for _, fault := range []string{"fork_data_lost", "cold_data_lost", "abi_untyped", "viewer_limit_absent", "concurrent_frozen"} {
		r, _ := runM604(t, map[string]int{fault: -1}, 2)
		if fault == "concurrent_frozen" {
			for _, m := range r.Measurements {
				if m.Metric == "concurrent_swipe_to_all_confirmed" {
					t.Fatal("incomplete confirmation counted")
				}
			}
			// A viewer that does not show input stops the run: device state is unknown.
			if len(r.Cycles) != 0 || len(r.Skipped) != 2 || !strings.HasPrefix(r.Skipped[0], "checkpoint_cycles") || !strings.HasPrefix(r.Skipped[1], "resumed_app_data") {
				t.Fatalf("%s: cycles ran or wrong skip: %v", fault, r.Skipped)
			}
			continue
		}
		if r.Passed || len(r.Cycles) != 2 || !r.Cycles[1].Passed || len(r.Skipped) != 0 {
			t.Fatalf("%s: passed=%t cycles=%d skipped=%v failures=%v", fault, r.Passed, len(r.Cycles), r.Skipped, r.Failures)
		}
	}
	// A durable app that cannot be written stops before stop/fork/start.
	r, _ := runM604(t, map[string]int{"durable_write_lost": -1}, 2)
	if len(r.Skipped) != 5 || !strings.HasPrefix(r.Skipped[0], "stop_fork_start") {
		t.Fatalf("skipped %v", r.Skipped)
	}
}

func TestM604FailedCycleSkipsFinalReadback(t *testing.T) {
	r, w := runM604(t, map[string]int{"resume_reset_app": 2}, 2)
	if r.Passed || !failedIDs(r)["M0-10.app_state"] || r.Teardown["passed"] != true || w.openViewers != 0 ||
		len(r.Skipped) != 1 || !strings.HasPrefix(r.Skipped[0], "resumed_app_data") {
		t.Fatalf("failed cycle: %v skipped=%v teardown=%v viewers=%d", r.Failures, r.Skipped, r.Teardown, w.openViewers)
	}
	for _, a := range r.Assertions {
		if strings.HasPrefix(a.ID, "M6-04.resumed.") {
			t.Fatalf("unexpected readback %s", a.ID)
		}
	}
}

func TestM604ConfigRefusedBeforeAnyMutation(t *testing.T) {
	for name, mutate := range map[string]func(*M604){
		"no set name":  func(m *M604) { m.AppSet = "" },
		"bad set name": func(m *M604) { m.AppSet = "Proposed set" },
		"empty set":    func(m *M604) { m.Apps = nil },
		"too many apps": func(m *M604) {
			// Distinct, pinned and otherwise valid, so only the count refuses it.
			for i := len(m.Apps); i <= MaxApps; i++ {
				apk := []byte(fmt.Sprint("extra apk ", i))
				sum := sha256.Sum256(apk)
				m.Apps = append(m.Apps, App{Name: fmt.Sprint("extra-", i), Package: fmt.Sprint("com.example.extra", i), Kind: AppABIRefused, APK: apk, APKSHA256: hex.EncodeToString(sum[:])})
			}
		},
		"repeated name":                       func(m *M604) { m.Apps[1].Name = m.Apps[0].Name },
		"repeated package":                    func(m *M604) { m.Apps[2].Package = m.Apps[0].Package },
		"durable uses probe name":             func(m *M604) { m.Apps[0].Name = "probe" },
		"ABI refusal uses probe name":         func(m *M604) { m.Apps[2].Name = "probe" },
		"probe package":                       func(m *M604) { m.Apps[2].Package = ProbePackage },
		"reserved package":                    func(m *M604) { m.Apps[2].Package = "com.agentscloud.textime" },
		"malformed package":                   func(m *M604) { m.Apps[2].Package = "com..bad" },
		"empty package":                       func(m *M604) { m.Apps[2].Package = "" },
		"bad name":                            func(m *M604) { m.Apps[0].Name = "Kotlin" },
		"unknown kind":                        func(m *M604) { m.Apps[0].Kind = "launch" },
		"unknown durable":                     func(m *M604) { m.Apps[0].Package = "com.example.app" },
		"unpinned bytes":                      func(m *M604) { m.Apps[0].APK = []byte("other") },
		"empty bytes":                         func(m *M604) { m.Apps[0].APK = nil },
		"no durable app":                      func(m *M604) { m.Apps = m.Apps[2:] },
		"zero swipes":                         func(m *M604) { m.GraphicsSwipes = 0 },
		"too many swipes":                     func(m *M604) { m.GraphicsSwipes = MaxGraphicsSwipes + 1 },
		"zero viewers":                        func(m *M604) { m.ConcurrentViewers = 0 },
		"four viewers leave no probe session": func(m *M604) { m.ConcurrentViewers = 4 },
		"above viewer limit":                  func(m *M604) { m.ConcurrentViewers = MaxConcurrentViewers + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			d := driver(w, 2)
			d.Config.M604 = m604Config(w)
			mutate(d.Config.M604)
			r := d.Run(context.Background())
			if r.Passed || !failedIDs(r)["config"] || len(w.machines) != 0 {
				t.Fatalf("not refused before mutation: %v", r.Failures)
			}
		})
	}
	// Boundaries are accepted.
	w := newWorld()
	m := m604Config(w)
	m.GraphicsSwipes, m.ConcurrentViewers = MaxGraphicsSwipes, maxProbedViewers
	if e := m.Validate(); e != nil {
		t.Fatal(e)
	}
	m.GraphicsSwipes, m.ConcurrentViewers, m.Apps = 1, 1, m.Apps[1:2]
	if e := m.Validate(); e != nil {
		t.Fatal(e)
	}
}

type graphicsReadScript struct {
	Viewer
	w      *world
	frames []*Frame
	gaps   []time.Duration
	onLast func()
}

func (v *graphicsReadScript) Frame(context.Context) (*Frame, error) {
	if len(v.frames) == 0 {
		return nil, errFake
	}
	f := *v.frames[0]
	v.w.now = v.w.now.Add(v.gaps[0])
	f.ReceivedAt = v.w.now
	v.frames, v.gaps = v.frames[1:], v.gaps[1:]
	if len(v.frames) == 0 && v.onLast != nil {
		v.onLast()
	}
	return &f, nil
}

func TestM604GraphicsWindows(t *testing.T) {
	w := newWorld()
	v := &fakeViewer{w: w, f: &fakeMachine{app: &appState{launched: true}}, width: 720, height: 1280}
	read := func(swipe string) *Frame {
		t.Helper()
		v.f.app.swipe = swipe
		f, err := v.Frame(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	left, right := read(SwipeLeft), read(SwipeRight)
	want, err := LocateProbe(right)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"interrupted_match", "concurrent", "read_error", "duplicate_time", "late_confirmation", "deadline_confirmation", "canceled_confirmation", "late_return", "prior_success"} {
		t.Run(name, func(t *testing.T) {
			d := driver(w, 2)
			d.Config.UITimeout = time.Second
			d.r = &Report{}
			if name == "prior_success" {
				_, _, err := d.graphicsSwipe(t.Context(), v, SwipeRight, want.ButtonSHA256, true)
				if err != nil || len(d.r.GraphicsWindows) != 1 {
					t.Fatal("missing initial successful window", err)
				}
			}
			before := slices.Clone(d.r.GraphicsWindows)
			// A wrong colour interrupts the first match. The eventual
			// confirmation must still count every complete read since frame 1.
			script := &graphicsReadScript{
				Viewer: v, w: w, frames: []*Frame{right, left, right, right},
				gaps: []time.Duration{300 * time.Millisecond, 125 * time.Millisecond, 250 * time.Millisecond, 125 * time.Millisecond},
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "deadline_confirmation":
				script.gaps[3] = 325 * time.Millisecond
			case "canceled_confirmation":
				script.onLast = cancel
			case "late_return":
				script.onLast = func() { w.now = w.now.Add(time.Second) }
			case "read_error", "prior_success":
				script.frames = script.frames[:3]
			case "duplicate_time":
				script.gaps[3] = 0
			case "late_confirmation":
				script.gaps[3] = time.Second
			}
			start := w.now
			_, seen, err := d.graphicsSwipe(ctx, script, SwipeRight, want.ButtonSHA256, name != "concurrent")
			if name == "interrupted_match" || name == "concurrent" {
				if err != nil || seen.Sub(start) != 675*time.Millisecond {
					t.Fatal("wrong matching frame", seen.Sub(start), err)
				}
			} else if err == nil {
				t.Fatal("failed swipe accepted")
			}
			if name != "interrupted_match" {
				if !slices.Equal(d.r.GraphicsWindows, before) {
					t.Fatalf("unexpected window change: %+v", d.r.GraphicsWindows)
				}
				if name == "concurrent" && len(d.r.samples["graphics_frame_interval"]) != 0 {
					t.Fatal("concurrent frames counted as solo samples")
				}
				return
			}
			expected := GraphicsWindow{Swipe: 1, Frames: 4, ElapsedSeconds: 0.5, ViewerFPS: 6}
			if !slices.Equal(d.r.GraphicsWindows, []GraphicsWindow{expected}) ||
				!slices.Equal(d.r.samples["graphics_frame_interval"], []float64{0.125, 0.25, 0.125}) {
				t.Fatalf("windows %+v intervals %v", d.r.GraphicsWindows, d.r.samples)
			}
		})
	}
}

func TestGraphicsWindowReport(t *testing.T) {
	for _, name := range []string{"empty", "measured"} {
		t.Run(name, func(t *testing.T) {
			r := &Report{}
			if name == "measured" {
				r.GraphicsWindows = []GraphicsWindow{{Swipe: 1, Frames: 4, ElapsedSeconds: 0.5, ViewerFPS: 6}}
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			rows, present := fields["graphics_windows"]
			if present != (name == "measured") {
				t.Fatal("incorrect graphics_windows presence", present)
			}
			if present {
				var windows []map[string]float64
				if err := json.Unmarshal(rows, &windows); err != nil || len(windows) != 1 || len(windows[0]) != 4 ||
					windows[0]["swipe"] != 1 || windows[0]["frames"] != 4 || windows[0]["elapsed_seconds"] != 0.5 || windows[0]["viewer_fps"] != 6 {
					t.Fatalf("invalid graphics window JSON: %s", rows)
				}
			}
			md := r.Markdown()
			for _, text := range []string{"## RFB viewer windows", "| Swipe | Complete frames | Elapsed (s) | Viewer frames/s |", "| 1 | 4 | 0.5 | 6 |", "Application FPS remains unknown."} {
				if strings.Contains(md, text) != present {
					t.Fatalf("incorrect viewer window disclosure %q", text)
				}
			}
		})
	}
}
