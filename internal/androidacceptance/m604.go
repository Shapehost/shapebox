package androidacceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/userclient"
)

// M6-04 representative applications, graphics profile and concurrent viewers.
// These steps run only when Config.M604 is set; the M6-01/02/03/05 and M0-10
// sequence is unchanged without it.

// App kinds in a named app set.
const (
	// The built-in probe uploads first and shares the guest filename namespace.
	probeUploadLabel = "probe"
	// AppDurable installs, launches and writes durable data through AC durable
	// screen v1, then proves the data on the fork and after cold restart.
	AppDurable = "durable"
	// AppABIRefused must be definitely refused before installation with
	// ABIRefusalCode and must not appear in the package list.
	AppABIRefused = "abi_refused"
	// ABIRefusalCode is the typed pre-install refusal for an APK without
	// x86_64 native code (audit slice M6-S1).
	ABIRefusalCode = androidops.RefusalNativeABI
	// MaxApps bounds one app set (each app records a few requests).
	MaxApps = 8
	// MaxGraphicsSwipes bounds the fixed swipe script.
	MaxGraphicsSwipes = 200
	// MaxConcurrentViewers is the control plane's live desktop sessions per
	// sign-in and per machine (internal/machines CreateDesktop).
	MaxConcurrentViewers = 4
	// Leave room for the extra session to reach the attachment pool.
	maxProbedViewers = MaxConcurrentViewers - 1
)

var appName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// App is one pinned APK of the selected app set.
type App struct {
	Name      string
	Package   string
	Kind      string
	APK       []byte
	APKSHA256 string
}

// M604 is the reviewed M6-04 configuration: one named app set and the
// profile parameters.
type M604 struct {
	AppSet            string
	Apps              []App
	GraphicsSwipes    int
	ConcurrentViewers int
}

// Validate refuses an app set the driver cannot judge: unknown kinds, durable
// apps without a known screen, repeated names or packages, the probe itself,
// unpinned bytes, and out-of-range profile parameters.
func (m *M604) Validate() error {
	if !appName.MatchString(m.AppSet) {
		return errors.New("m6_04: app_set name required")
	}
	if len(m.Apps) == 0 || len(m.Apps) > MaxApps {
		return fmt.Errorf("m6_04: app set needs 1..%d apps", MaxApps)
	}
	names, packages, durable := map[string]bool{probeUploadLabel: true}, map[string]bool{}, 0
	for _, a := range m.Apps {
		sum := sha256.Sum256(a.APK)
		switch {
		case !appName.MatchString(a.Name) || names[a.Name]:
			return fmt.Errorf("m6_04: app name %q invalid or repeated", a.Name)
		case !androidops.TenantPackage(a.Package) || a.Package == ProbePackage || packages[a.Package]:
			return fmt.Errorf("m6_04: app %s package %q invalid or repeated", a.Name, a.Package)
		case a.Kind != AppDurable && a.Kind != AppABIRefused:
			return fmt.Errorf("m6_04: app %s kind must be %s or %s", a.Name, AppDurable, AppABIRefused)
		case a.Kind == AppDurable && DurableFixtures[a.Package] == [3]int{}:
			return fmt.Errorf("m6_04: app %s package %s has no known durable screen", a.Name, a.Package)
		// The two 2026-11-30 builds have identical durable payloads
		// that can report success after a failed write. Reject their
		// signed pins even if a different package or kind is claimed.
		case a.APKSHA256 == "3d260da8657d9fece9c608301c8b3b0ce1e73dd8c60ddb0f355f90f9a859902d" ||
			a.APKSHA256 == "0338f70e3a8f3e4d77faa9ca4d48b2853fcf94f04c5b07ef10fcf2809be1117e" ||
			a.APKSHA256 == "56c0813adf6a0552cd1d875864c2b797594af0b25ef7de81264684742575437b" ||
			a.APKSHA256 == "6df9b336f05a0c8575c72230a7e212781546d0b8978ddf6f3b323d05d6e18368":
			return fmt.Errorf("m6_04: app %s uses a historical durable APK. Rebuild and review the new pin", a.Name)
		case len(a.APK) == 0 || hex.EncodeToString(sum[:]) != a.APKSHA256:
			return fmt.Errorf("m6_04: app %s bytes differ from apk_sha256", a.Name)
		}
		names[a.Name], packages[a.Package] = true, true
		if a.Kind == AppDurable {
			durable++
		}
	}
	switch {
	case durable == 0:
		return errors.New("m6_04: app set needs at least one durable app")
	case m.GraphicsSwipes < 1 || m.GraphicsSwipes > MaxGraphicsSwipes:
		return fmt.Errorf("m6_04: graphics_swipes must be 1..%d", MaxGraphicsSwipes)
	case m.ConcurrentViewers < 1 || m.ConcurrentViewers > maxProbedViewers:
		return fmt.Errorf("m6_04: concurrent_viewers must be 1..%d (the installed per-user desktop stream limit with room for one more session)", maxProbedViewers)
	}
	return nil
}

func uploadName(label string) string { return "agents-cloud-acceptance-" + label + ".apk" }

// installApp uploads one pinned APK and installs it, requiring the installed
// base APK hash and package to equal the pin.
func (d *Driver) installApp(ctx context.Context, machine, label, file, pkg string, apk []byte, sum, prefix, scenario string) bool {
	up, ok := d.uploadAPK(ctx, "apk-"+label, machine, file, apk, sum, prefix+"_upload", scenario)
	if !ok {
		return false
	}
	b := d.binding
	res, _, e := d.android(ctx, machine, AndroidRequest{Action: "install", Binding: &b, TransferID: up.TransferID, Upload: &up.Upload})
	return d.check(prefix+"_install", scenario, "installed base APK hash equals the pin and package is "+pkg, e == nil && res.InstalledSHA256 == sum && res.Package == pkg, errText(e, func() string {
		if res == nil {
			return ""
		}
		return res.Package + " " + res.InstalledSHA256
	}()))
}

// waitDurable reads frames until the durable screen satisfies want on two
// consecutive identical observations.
func (d *Driver) waitDurable(ctx context.Context, v Viewer, want DurableScreen) (DurableScreen, *Frame, error) {
	var s DurableScreen
	var f *Frame
	previous := ""
	_, e := d.wait(ctx, d.Config.UITimeout, func(ctx context.Context) (bool, string, error) {
		var e error
		if f, e = d.readFrame(ctx, v); e != nil {
			return false, "", e
		}
		located, le := LocateDurable(f)
		if le != nil {
			previous = ""
			return false, le.Error(), nil
		}
		settled := located.String() == previous
		previous = located.String()
		s = located
		if located.Package != want.Package {
			return false, previous, nil
		}
		// A single decoded failure from this app invalidates the run.
		// Waiting for another frame could hide it after activity recreation.
		if located.State == DurableBad {
			return false, previous, fmt.Errorf("durable fixture reported failure: %s", previous)
		}
		if !settled {
			return false, previous, nil
		}
		// A fresh install must be empty on the first settled observation.
		// After a tap, allow the previous generation while the write finishes.
		return want.State == DurableNone || located.Same(want), previous, nil
	})
	return s, f, e
}

// stepAppSet installs every app of the selected set on the source. Each
// durable app must launch to a fresh empty record, then one tap must write
// generation 1 durably; each ABI-refused app must be definitely refused with
// the typed code and stay absent from the package list. A durable app failure
// stops the run (later steps depend on its data); ABI refusal findings are
// recorded without stopping it, so the step returns nil after the loop.
func (d *Driver) stepAppSet(ctx context.Context) error {
	for _, a := range d.Config.M604.Apps {
		prefix := "M6-04.app." + a.Name
		if a.Kind == AppABIRefused {
			d.refuseApp(ctx, a, prefix)
			continue
		}
		if !d.installApp(ctx, d.source.ID, a.Name, uploadName(a.Name), a.Package, a.APK, a.APKSHA256, prefix+".apk", "M6-04 app set "+d.Config.M604.AppSet) {
			return errStop
		}
		if !d.packagePresentAs(ctx, d.source.ID, a.Package, prefix+".list", "M6-04 app list") {
			return errStop
		}
		if d.launchAs(ctx, d.source.ID, a.Package, prefix+".launch") != nil {
			return errStop
		}
		v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, prefix+".viewer", "M6-04 app UI")
		if !ok {
			return errStop
		}
		ok = d.writeDurable(ctx, v, a, prefix)
		v.Close()
		if !ok {
			return errStop
		}
	}
	return nil
}

func (d *Driver) writeDurable(ctx context.Context, v Viewer, a App, prefix string) bool {
	fresh := DurableExpect(a.Package, 0)
	s, f, e := d.waitDurable(ctx, v, fresh)
	if !d.check(prefix+".fresh_record", "M6-04 durable data", "fresh install shows "+fresh.String(), e == nil && s.Same(fresh), errText(e, s.String())) {
		return false
	}
	if _, e = d.screenshot("app-"+a.Name+"-fresh", f); e != nil {
		return d.fail(prefix+".screenshot", "M6-04 app UI", e)
	}
	if !d.advanceDurable(ctx, v, s, prefix, "app-"+a.Name+"-written") {
		return false
	}
	if d.written == nil {
		d.written = map[string]int{}
	}
	d.written[a.Package] = s.Generation + 1
	return true
}

// advanceDurable writes exactly once and verifies the fixture's readback.
// The fork advances independently and must never change the source expectation.
func (d *Driver) advanceDurable(ctx context.Context, v Viewer, current DurableScreen, prefix, label string) bool {
	if e := v.Tap(ctx, current.WriteX, current.WriteY); e != nil {
		return d.fail(prefix+".durable_write", "M6-04 durable data", e)
	}
	want := DurableExpect(current.Package, current.Generation+1)
	s, f, e := d.waitDurable(ctx, v, want)
	if !d.check(prefix+".durable_write", "M6-04 durable data", "one tap writes and reads back "+want.String(), e == nil, errText(e, s.String())) {
		return false
	}
	if _, e = d.screenshot(label, f); e != nil {
		return d.fail(prefix+".screenshot", "M6-04 app UI", e)
	}
	return true
}

// refuseApp records the typed pre-install refusal of an app with no x86_64
// native code. Neither outcome changes device state the later steps use, so a
// failure is recorded without stopping the run.
func (d *Driver) refuseApp(ctx context.Context, a App, prefix string) {
	up, ok := d.uploadAPK(ctx, "apk-"+a.Name, d.source.ID, uploadName(a.Name), a.APK, a.APKSHA256, prefix+".apk_upload", "M6-04 ABI refusal")
	if !ok {
		return
	}
	b := d.binding
	// The guest reports an ABI refusal as a completed typed install result.
	// An admission error or a diagnostic on stderr cannot prove that verdict.
	res, _, e := d.android(ctx, d.source.ID, AndroidRequest{Action: "install", Binding: &b, TransferID: up.TransferID, Upload: &up.Upload})
	var refusal *androidops.InstallRefusal
	observed := "no typed install refusal"
	if e == nil {
		refusal = androidops.RefusalOf(*res)
		if refusal != nil {
			observed = refusal.Code + " " + refusal.Package + " " + strings.Join(refusal.APKNativeABIs, ",")
		}
	}
	d.check(prefix+".abi_refused", "M6-04 ABI refusal", "install of "+a.Package+" refused with "+ABIRefusalCode+" before the package manager",
		refusal != nil && refusal.Code == ABIRefusalCode && refusal.Package == a.Package, errText(e, observed))
	res, _, e = d.android(ctx, d.source.ID, AndroidRequest{Action: "list", Binding: &b})
	d.check(prefix+".not_installed", "M6-04 ABI refusal", "third-party package list lacks "+a.Package, e == nil && !slices.Contains(res.Packages, a.Package), errText(e, func() string {
		if res == nil {
			return ""
		}
		return strings.Join(res.Packages, ",")
	}()))
}

// verifyDurable launches every durable app written earlier on machine and
// requires its screen to show exactly the written record. It is used on the
// fork (data copied as disclosed) and on the source after clean stop and
// cold start (data durable across the boot).
func (d *Driver) verifyDurable(ctx context.Context, machine, phase string) bool {
	ok := true
	for _, a := range d.Config.M604.Apps {
		generation, written := d.written[a.Package]
		if a.Kind != AppDurable || !written {
			continue
		}
		prefix := "M6-04." + phase + "." + a.Name
		scenario := "M6-04 durable data (" + phase + ")"
		if d.launchAs(ctx, machine, a.Package, prefix+".launch") != nil {
			ok = false
			continue
		}
		v, _, opened := d.openViewer(ctx, machine, "portrait", 720, 1280, prefix+".viewer", scenario)
		if !opened {
			ok = false
			continue
		}
		want := DurableExpect(a.Package, generation)
		s, f, e := d.waitDurable(ctx, v, want)
		if d.check(prefix+".durable_retained", scenario, "app reads back "+want.String(), e == nil, errText(e, s.String())) {
			if _, e = d.screenshot("app-"+a.Name+"-"+phase, f); e != nil {
				ok = d.fail(prefix+".screenshot", scenario, e)
			} else if phase == "fork" && !d.advanceDurable(ctx, v, s, prefix, "app-"+a.Name+"-advanced") {
				ok = false
			}
		} else {
			ok = false
		}
		v.Close()
	}
	return ok
}

// graphicsSwipe reads complete frames back to back, with no poll sleep, until
// the probe shows next on two consecutive frames. It returns the settled
// screen and the receive time of the first frame of the matching run, and it
// samples consecutive reads only within a single solo swipe. Intervals across
// gestures include the paced drag, and concurrent viewers have a separate metric.
func (d *Driver) graphicsSwipe(ctx context.Context, v Viewer, next, button string, solo bool) (ProbeScreen, time.Time, error) {
	start := d.Now()
	end := start.Add(d.Config.UITimeout)
	ctx, cancel := context.WithTimeout(ctx, d.Config.UITimeout)
	defer cancel()
	var first, last, windowStart time.Time
	var frames int
	var got ProbeScreen
	matched := 0
	for {
		if err := ctx.Err(); err != nil {
			return got, first, err
		}
		if !d.Now().Before(end) {
			return got, first, context.DeadlineExceeded
		}
		f, e := d.readFrame(ctx, v)
		if e != nil {
			return got, first, e
		}
		if f.ReceivedAt.Before(start) || !f.ReceivedAt.After(last) {
			return got, first, errors.New("invalid swipe frame timestamp")
		}
		s, le := LocateProbe(f)
		if err := ctx.Err(); err != nil {
			return got, first, err
		}
		if !f.ReceivedAt.Before(end) || !d.Now().Before(end) {
			return got, first, fmt.Errorf("deadline %s exceeded waiting for swipe %s", d.Config.UITimeout, next)
		}
		if solo {
			if frames == 0 {
				windowStart = f.ReceivedAt
			} else {
				d.r.sample("graphics_frame_interval", f.ReceivedAt.Sub(last).Seconds())
			}
			frames++
		}
		last = f.ReceivedAt
		switch {
		case le == nil && s.Swipe == next && s.ButtonSHA256 == button && matched > 0:
			if solo {
				// Count every complete read through confirmation, including
				// frames before the new colour first appeared.
				elapsed := last.Sub(windowStart).Seconds()
				d.r.GraphicsWindows = append(d.r.GraphicsWindows, GraphicsWindow{
					Swipe: len(d.r.GraphicsWindows) + 1, Frames: frames,
					ElapsedSeconds: elapsed, ViewerFPS: float64(frames-1) / elapsed,
				})
			}
			return s, first, nil
		case le == nil && s.Swipe == next && s.ButtonSHA256 == button:
			got, first, matched = s, f.ReceivedAt, 1
		default:
			matched = 0
		}
	}
}

// stepGraphicsProfile runs the fixed swipe script on the probe (software
// rendering) and records swipe-to-frame latency, frame intervals and the
// node cgroup CPU of the runtime. Frames are read back to back during the
// script, so the timings are not quantized by the poll interval. No pass line
// is invented: the step fails only when the script cannot complete or the CPU
// evidence is missing.
func (d *Driver) stepGraphicsProfile(ctx context.Context) error {
	mark := len(d.r.Failures)
	v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M6-04.graphics_viewer", "M6-04 graphics profile")
	if !ok {
		return errStop
	}
	defer v.Close()
	want := d.expected
	got, _, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == want.Swipe && s.ButtonSHA256 == want.ButtonSHA256 })
	if !d.check("M6-04.graphics_probe_visible", "M6-04 graphics profile", "probe shows the established state before the script", e == nil, errText(e, "swipe "+got.Swipe)) {
		return errStop
	}
	before, cpuErr := d.Observer.CPU(ctx, refOf(d.source))
	n := d.Config.M604.GraphicsSwipes
	for i := 1; i <= n; i++ {
		next, x1, x2 := SwipeLeft, 540, 180
		if got.Swipe == SwipeLeft {
			next, x1, x2 = SwipeRight, 180, 540
		}
		mid := (got.SwipeTop + got.SwipeBottom) / 2
		t := d.Now()
		var seen time.Time
		if e = v.Swipe(ctx, x1, mid, x2, mid); e == nil {
			got, seen, e = d.graphicsSwipe(ctx, v, next, want.ButtonSHA256, true)
		}
		if e != nil {
			d.check("M6-04.graphics_script", "M6-04 graphics profile", fmt.Sprintf("%d alternating swipes each visible with unchanged tap count within %s", n, d.Config.UITimeout), false, fmt.Sprintf("swipe %d: %v", i, e))
			return errStop
		}
		d.r.sample("graphics_swipe_to_frame", seen.Sub(t).Seconds())
	}
	d.check("M6-04.graphics_script", "M6-04 graphics profile", fmt.Sprintf("%d alternating swipes each visible with unchanged tap count within %s", n, d.Config.UITimeout), true, fmt.Sprintf("%d swipes, final %s", n, got.Swipe))
	d.expected = got
	after, e := d.Observer.CPU(ctx, refOf(d.source))
	if cpuErr == nil {
		cpuErr = e
	}
	wall := after.HostMonotonicNS - before.HostMonotonicNS
	used := after.UsageUSec - before.UsageUSec
	if d.check("M6-04.graphics_cpu", "M6-04 graphics profile", "runtime cgroup CPU sampled before and after the script on the same cgroup", cpuErr == nil && after.Cgroup == before.Cgroup && wall > 0 && used >= 0, errText(cpuErr, fmt.Sprintf("%s used %dus over %dns", after.Cgroup, used, wall))) {
		d.r.sample("graphics_node_cpu_cores", float64(used)*1000/float64(wall))
	}
	return d.since(mark)
}

// stepConcurrentViewers holds the configured number of control viewers on
// the source at once, proves each sees the same probe state and input from
// one, then requires the user share to refuse another attachment.
func (d *Driver) stepConcurrentViewers(ctx context.Context) error {
	n := d.Config.M604.ConcurrentViewers
	var open []Viewer
	defer func() {
		for _, v := range open {
			v.Close()
		}
	}()
	for i := 1; i <= n; i++ {
		v, _, ok := d.openViewer(ctx, d.source.ID, "portrait", 720, 1280, "M6-04.concurrent_open", fmt.Sprintf("M6-04 concurrent viewer %d of %d", i, n))
		if !ok {
			return errStop
		}
		open = append(open, v)
	}
	want := d.expected
	for i, v := range open {
		got, _, e := d.waitScreen(ctx, v, func(s ProbeScreen) bool { return s.Swipe == want.Swipe && s.ButtonSHA256 == want.ButtonSHA256 })
		if !d.check("M6-04.concurrent_same_state", fmt.Sprintf("M6-04 concurrent viewer %d of %d", i+1, n), "every concurrent viewer shows the same probe state", e == nil, errText(e, "swipe "+got.Swipe)) {
			return errStop
		}
	}
	next, x1, x2 := SwipeLeft, 540, 180
	if want.Swipe == SwipeLeft {
		next, x1, x2 = SwipeRight, 180, 540
	}
	mid := (want.SwipeTop + want.SwipeBottom) / 2
	sent := d.Now()
	if e := open[0].Swipe(ctx, x1, mid, x2, mid); e != nil {
		d.fail("M6-04.concurrent_input_visible", "M6-04 concurrent viewers", e)
		return errStop
	}
	var got ProbeScreen
	for i, v := range open {
		s, _, e := d.graphicsSwipe(ctx, v, next, want.ButtonSHA256, false)
		if !d.check("M6-04.concurrent_input_visible", fmt.Sprintf("M6-04 concurrent viewer %d of %d", i+1, n), "a swipe through viewer 1 is visible on every viewer with unchanged tap count", e == nil, errText(e, "swipe "+s.Swipe)) {
			return errStop
		}
		got = s
	}
	// All streams stay open. Each viewer is read in turn, so this measures
	// total confirmation time, including the driver's sequential reads.
	d.r.sample("concurrent_swipe_to_all_confirmed", d.Now().Sub(sent).Seconds())
	d.expected = got
	extra, e := d.API.OpenViewer(ctx, d.source.ID, "portrait")
	var refused *userclient.APIError
	observed := "opened"
	switch {
	case e == nil:
		extra.Close()
	case errors.As(e, &refused):
		observed = fmt.Sprintf("%d %s scope=%s", refused.Status, refused.Code, refused.DesktopCapacityScope)
	default:
		observed = e.Error()
	}
	userLimit := refused != nil && refused.Status == 429 && refused.Code == "desktop_capacity" && refused.DesktopCapacityScope == "user"
	d.check("M6-04.concurrent_limit_refused", "M6-04 concurrent viewers", fmt.Sprintf("viewer %d attachment returns 429 desktop_capacity scope=user", n+1), userLimit, observed)
	return nil
}

// m604Identity records the app set pins in the report identity.
func (d *Driver) m604Identity() {
	m := d.Config.M604
	d.r.Identity["app_set"] = m.AppSet
	for _, a := range m.Apps {
		d.r.Identity["app_"+a.Name] = a.Kind + " " + a.Package + " " + a.APKSHA256
	}
	d.r.Identity["graphics_swipes"] = fmt.Sprint(m.GraphicsSwipes)
	d.r.Identity["concurrent_viewers"] = fmt.Sprint(m.ConcurrentViewers)
}
