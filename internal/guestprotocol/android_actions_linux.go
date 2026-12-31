//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/androidtext"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreamidentity"
)

// Action exposes fixed Android operations. Tenant input never selects an
// executable, ADB endpoint, host path, shell script, or Android command option.
func (b *linuxAndroidBackend) Action(ctx context.Context, p AndroidProfile, q androidops.Request, binding androidops.Binding, operation string) (androidops.Result, error) {
	result := androidops.Result{Version: 1, OperationID: operation, DeviceID: q.DeviceID, Action: q.Action}
	raw, err := b.run(ctx, "/usr/bin/docker", "inspect", "--type", "container", p.Container)
	var containers []androidContainer
	if err != nil || json.Unmarshal(raw, &containers) != nil || len(containers) != 1 {
		return result, errAndroid
	}
	binding.ContainerID = containers[0].ID
	binding.ContainerEpoch, err = androidContainerEpoch(containers[0])
	if err != nil {
		return result, err
	}
	if !binding.Valid() || (q.Binding != nil && *q.Binding != binding) {
		return result, errAndroid
	}
	// The app_process runtime paths are specific to the reviewed image.
	if q.Action == "text" && (p.ImageID != androidruntime.ImageID || containers[0].Image != p.ImageID) {
		return result, errAndroid
	}
	observation := AndroidObserveRequest{Version: 1, GuestBootID: binding.GuestBootID, AgentEpoch: binding.AgentEpoch, ProfileSHA256: binding.ProfileSHA256, ContainerID: binding.ContainerID}
	ready, err := b.Observe(ctx, p, observation)
	if err != nil || ready.ValidateFor(observation, p) != nil || !ready.Ready {
		return result, errAndroid
	}
	checkAt := func(step context.Context) error {
		c, e := b.container(step, p, observation)
		if e != nil {
			return e
		}
		epoch, e := androidContainerEpoch(c)
		if e != nil || epoch != binding.ContainerEpoch {
			return errAndroid
		}
		return nil
	}
	checkIncarnation := func() error { return checkAt(ctx) }
	if err := checkIncarnation(); err != nil {
		return result, err
	}
	result.Binding = binding
	android := func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, errAndroid
		}
		args[0] = "/system/bin/" + args[0]
		if e := checkIncarnation(); e != nil {
			return nil, e
		}
		out, e := b.run(ctx, "/usr/bin/docker", append([]string{"exec", binding.ContainerID}, args...)...)
		if e != nil {
			return nil, e
		}
		if e = checkIncarnation(); e != nil {
			return nil, e
		}
		return out, nil
	}
	switch q.Action {
	case "text":
		store := androidorientation.System()
		owner := orientationOwner(binding.GuestBootID, binding.ContainerEpoch)
		state, e := store.Init(ctx, owner, ready.Width, ready.Height)
		if e != nil || state.Epoch != q.DisplayEpoch {
			return result, errAndroid
		}
		if err = store.Lease(ctx, owner, state, func() error {
			return androidtext.Send(ctx, b.run, binding.ContainerID, operation, q.Text, checkIncarnation)
		}); err != nil {
			if err == androidtext.ErrNoEditor && checkIncarnation() != nil {
				return result, errAndroid
			}
			return result, err
		}
	case "logcat":
		result.Log, result.LogTruncated, err = readAndroidLog(ctx, b.run, binding.ContainerID, checkIncarnation)
		if err != nil {
			return result, err
		}
	case "describe", "orientation":
		store := androidorientation.System()
		owner := orientationOwner(binding.GuestBootID, binding.ContainerEpoch)
		current, e := store.Init(ctx, owner, ready.Width, ready.Height)
		if e != nil {
			return result, e
		}
		if q.Action == "orientation" {
			current, e = store.Rotate(ctx, owner, q.DisplayEpoch, q.Orientation, func(w, h int) error {
				return b.rotateDisplay(ctx, binding.ContainerID, q.Orientation, w, h, checkAt)
			})
			if e != nil {
				// A dispatched rotation returns the newly written snapshot,
				// even on failure. Only a pre-dispatch refusal is definite.
				if e == androidorientation.ErrStaleEpoch && (current.Epoch != "" || checkIncarnation() != nil) {
					return result, errAndroid
				}
				return result, e
			}
		}
		result.Display = &current
	case "list":
		raw, err = android("pm", "list", "packages", "-3")
		if err != nil {
			return result, err
		}
		result.Packages, err = parseAndroidPackages(raw)
		filtered := result.Packages[:0]
		for _, name := range result.Packages {
			if name != androidtext.Package {
				filtered = append(filtered, name)
			}
		}
		result.Packages = filtered
		if err != nil {
			return result, err
		}
	case "uninstall":
		if err = uninstallAndroidPackage(android, q.Package); err != nil {
			return result, err
		}
		result.Package = q.Package
	case "launch":
		// On Android 14 --brief prints resolver details before the name.
		// Request only the component and reject extra output before launch.
		raw, err = android("cmd", "package", "resolve-activity", "--components", "--user", "0", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", q.Package)
		component := strings.TrimSuffix(string(raw), "\n")
		if err != nil || !androidops.ValidActivity(component, q.Package) {
			return result, errAndroid
		}
		raw, err = android("am", "start", "-W", "--user", "0", "-n", component)
		if err != nil || !confirmedAndroidLaunch(raw, component) {
			return result, errAndroid
		}
		result.Package = q.Package
		result.Activity = component
	case "install":
		lease, release, e := guestfilestreamidentity.Acquire(ctx, binding.GuestBootID, q.Upload.Command.AgentEpoch)
		if e != nil {
			return result, e
		}
		defer release()
		ctx = lease
		engine, e := fs.NewEngine("/data", func(context.Context) (string, string, error) {
			if err := lease.Err(); err != nil {
				return "", "", err
			}
			return binding.GuestBootID, q.Upload.Command.AgentEpoch, nil
		})
		if e != nil {
			return result, e
		}
		defer engine.Close(context.Background())
		var inspected androidops.APK
		err = engine.ConsumeCommitted(ctx, q.Upload.Command, q.Upload.Descriptor, q.Upload.Receipt, func(apk *os.File) error {
			info, e := installSealedAPK(apk, q.Upload.Descriptor.Size, func(packageName string) error {
				return b.packageInstall(ctx, binding.ContainerID, apk, q.Upload.Descriptor, packageName, checkIncarnation)
			})
			if e != nil {
				return e
			}
			inspected = info
			return nil
		})
		if err != nil {
			return result, err
		}
		installOutcome(&result, inspected, q.Upload.Descriptor.ContentSHA256)
	default:
		return result, errAndroid
	}
	if err := checkIncarnation(); err != nil {
		return result, err
	}
	if !result.ValidFor(q, operation) {
		return result, errAndroid
	}
	return result, nil
}

// am start -W emits one status, the resolved activity and a final Complete
// line. Startup and timing details cannot stand in for these fields.
func confirmedAndroidLaunch(raw []byte, component string) bool {
	status, activity := false, false
	report, complete := strings.CutSuffix(string(raw), "Complete\n")
	if !complete || !strings.HasSuffix(report, "\n") {
		return false
	}
	for line := range strings.Lines(report) {
		switch {
		case strings.HasPrefix(line, "Status:"):
			if status || line != "Status: ok\n" {
				return false
			}
			status = true
		case strings.HasPrefix(line, "Activity:"):
			if !status || activity || line != "Activity: "+component+"\n" {
				return false
			}
			activity = true
		case line == "Complete\n":
			return false
		}
	}
	return status && activity
}

// packageInstall streams the sealed APK to the package manager and proves the
// installed base APK. It is reached only for an APK installSealedAPK accepted.
func (b *linuxAndroidBackend) packageInstall(ctx context.Context, container string, apk *os.File, descriptor fs.Descriptor, packageName string, checkIncarnation func() error) error {
	// Recheck the fixed container immediately before consuming the sealed file.
	if e := checkIncarnation(); e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "-i", container, "/system/bin/cmd", "package", "install", "-S", strconv.FormatInt(descriptor.Size, 10))
	cmd.WaitDelay = time.Second
	cmd.Stdin = apk
	out := &androidActionOutput{}
	cmd.Stdout = out
	cmd.Stderr = out
	if e := cmd.Run(); e != nil {
		return e
	}
	if strings.TrimSpace(out.String()) != "Success" {
		return errAndroid
	}
	if e := verifyInstalledAndroidAPK(ctx, b.run, container, packageName, descriptor.ContentSHA256); e != nil {
		return e
	}
	return ctx.Err()
}
func parseAndroidPackages(raw []byte) ([]string, error) {
	if len(raw) > MaxOutput {
		return nil, errors.New("Android package list exceeds bound")
	}
	packages := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		p, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "package:")
		if !ok || !androidops.ValidPackage(p) || len(packages) >= androidops.MaxPackages {
			return nil, errAndroid
		}
		packages = append(packages, p)
	}
	sort.Strings(packages)
	for i := 1; i < len(packages); i++ {
		if packages[i-1] == packages[i] {
			return nil, errAndroid
		}
	}
	return packages, nil
}

type androidActionOutput struct{ bytes.Buffer }

func (o *androidActionOutput) Write(p []byte) (int, error) {
	if o.Len()+len(p) > MaxOutput {
		return 0, errAndroid
	}
	return o.Buffer.Write(p)
}

// verifyInstalledAndroidAPK checks the installed base APK and repeats package
// resolution after hashing. Paths originate in package manager, never the user,
// and must describe exactly this package's base APK (no splits or traversal).
func verifyInstalledAndroidAPK(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), container, packageName, expected string) error {
	if !androidDigest.MatchString(container) || !androidops.ValidPackage(packageName) || !androidDigest.MatchString(expected) {
		return errAndroid
	}
	resolve := func() (string, error) {
		raw, e := run(ctx, "/usr/bin/docker", "exec", container, "/system/bin/pm", "path", "--user", "0", packageName)
		if e != nil || len(raw) > 4096 {
			return "", errAndroid
		}
		path := strings.TrimSpace(string(raw))
		expression := regexp.MustCompile(`^package:(/data/app/(?:~~[A-Za-z0-9_=-]+/)?` + regexp.QuoteMeta(packageName) + `-[A-Za-z0-9_=-]+/base\.apk)$`)
		match := expression.FindStringSubmatch(path)
		if len(match) != 2 {
			return "", errAndroid
		}
		return match[1], nil
	}
	path, e := resolve()
	if e != nil {
		return e
	}
	raw, e := run(ctx, "/usr/bin/docker", "exec", container, "/system/bin/toybox", "sha256sum", path)
	fields := strings.Fields(string(raw))
	if e != nil || len(raw) > 8192 || len(fields) != 2 || fields[0] != expected || fields[1] != path {
		return errAndroid
	}
	after, e := resolve()
	if e != nil || after != path {
		return errAndroid
	}
	return nil
}

// A same-ID restart is a distinct signed product incarnation. This is separate
// from the control and file-stream service epochs and is checked around actions.
func androidContainerEpoch(c androidContainer) (string, error) {
	epoch, err := androidruntime.ContainerEpoch(c.ID, c.State.Running, c.State.Pid, c.State.StartedAt)
	if err != nil {
		return "", errAndroid
	}
	return epoch, nil
}

// Return a UTF-8 suffix only; never reinterpret invalid bytes or split a rune.
func boundedAndroidLog(raw []byte) (string, bool, error) {
	if !utf8.Valid(raw) {
		return "", false, errAndroid
	}
	truncated := len(raw) > androidops.MaxLogBytes
	if truncated {
		raw = raw[len(raw)-androidops.MaxLogBytes:]
		for len(raw) > 0 && !utf8.RuneStart(raw[0]) {
			raw = raw[1:]
		}
	}
	return string(raw), truncated, nil
}

func readAndroidLog(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), container string, check func() error) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := check(); err != nil {
		return "", false, err
	}
	raw, err := run(ctx, "/usr/bin/docker", "exec", container, "/system/bin/logcat", "-b", "main", "-d", "-t", "64", "-v", "brief")
	if err != nil {
		return "", false, err
	}
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if err = check(); err != nil {
		return "", false, err
	}
	return boundedAndroidLog(raw)
}

// Only remove a confirmed third-party package from the managed Android user.
// Every call is wrapped by Action's before/after incarnation checks.
func uninstallAndroidPackage(android func(...string) ([]byte, error), packageName string) error {
	if !androidops.ValidPackage(packageName) || packageName == androidtext.Package {
		return errAndroid
	}
	query := func(args ...string) (bool, error) {
		raw, err := android(args...)
		if err != nil {
			return false, err
		}
		packages, err := parseAndroidPackages(raw)
		if err != nil {
			return false, err
		}
		for _, p := range packages {
			if p == packageName {
				return true, nil
			}
		}
		return false, nil
	}
	third, err := query("pm", "list", "packages", "-3", "--user", "0", packageName)
	if err != nil || !third {
		return errAndroid
	}
	system, err := query("pm", "list", "packages", "-s", "--user", "0", packageName)
	if err != nil || system {
		return errAndroid
	}
	raw, err := android("cmd", "package", "uninstall", "--user", "0", packageName)
	if err != nil || strings.TrimSpace(string(raw)) != "Success" {
		return errAndroid
	}
	remains, err := query("pm", "list", "packages", "--user", "0", packageName)
	if err != nil || remains {
		return errAndroid
	}
	return nil
}
