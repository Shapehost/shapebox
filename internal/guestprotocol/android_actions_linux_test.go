//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
)

func TestAndroidPackageListBounds(t *testing.T) {
	got, err := parseAndroidPackages([]byte("package:org.example.second\npackage:org.example.first\n"))
	if err != nil || len(got) != 2 || got[0] != "org.example.first" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"package:--user", "package:org.example;id", "other:org.example.app", "package:org.example.app\npackage:org.example.app\n", strings.Repeat("package:org.example.app\n", 129)} {
		if _, err := parseAndroidPackages([]byte(bad)); err == nil {
			t.Fatal("invalid package list accepted")
		}
	}
}

func TestAndroidInstalledAPKProof(t *testing.T) {
	container := strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)
	pkg := "org.example.application"
	path := "/data/app/~~random/" + pkg + "-random/base.apk"
	for _, failure := range []string{"", "missing", "foreign-package", "split", "hash", "hash-path", "substitution"} {
		t.Run(failure, func(t *testing.T) {
			resolves := 0
			hashes := 0
			run := func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if binary != "/usr/bin/docker" || len(args) < 4 || args[0] != "exec" || args[1] != container {
					t.Fatal(binary, args)
				}
				if args[2] == "/system/bin/pm" {
					resolves++
					if strings.Join(args[3:], " ") != "path --user 0 "+pkg {
						t.Fatal(args)
					}
					value := path
					switch failure {
					case "missing":
						return []byte(""), nil
					case "foreign-package":
						value = "/data/app/org.other.app-token/base.apk"
					case "split":
						return []byte("package:" + path + "\npackage:/data/app/split.apk\n"), nil
					case "substitution":
						if resolves > 1 {
							value = "/data/app/~~other/" + pkg + "-random/base.apk"
						}
					}
					return []byte("package:" + value + "\n"), nil
				}
				if args[2] != "/system/bin/toybox" || args[3] != "sha256sum" || len(args) != 5 || args[4] != path {
					t.Fatal(args)
				}
				hashes++
				sha := digest
				name := path
				if failure == "hash" {
					sha = strings.Repeat("c", 64)
				}
				if failure == "hash-path" {
					name = "/other"
				}
				return []byte(sha + "  " + name + "\n"), nil
			}
			e := verifyInstalledAndroidAPK(context.Background(), run, container, pkg, digest)
			if (e == nil) != (failure == "") {
				t.Fatal(failure, e)
			}
			if failure == "" && (resolves != 2 || hashes != 1) {
				t.Fatal("incomplete proof", resolves, hashes)
			}
		})
	}
}

func TestAndroidTextRequiresPinnedRuntime(t *testing.T) {
	if androidruntime.ImageID != "sha256:639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392" ||
		androidruntime.ArchiveSHA256 != "caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8" {
		t.Fatal("recheck the managed IME runtime paths for this image")
	}
	for _, pinnedProfile := range []bool{false, true} {
		p, q := androidFixture()
		c := androidTestContainer(q, p)
		if pinnedProfile {
			p.ImageID = androidruntime.ImageID // live image still differs
			q.ProfileSHA256 = p.SHA256()
		}
		c.State.StartedAt = "2026-11-15T10:00:00Z"
		epoch, err := androidContainerEpoch(c)
		if err != nil {
			t.Fatal(err)
		}
		binding := androidops.Binding{Version: 2, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, ProfileSHA256: q.ProfileSHA256, ContainerID: c.ID, ContainerEpoch: epoch}
		request := androidops.Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "text", Binding: &binding, DisplayEpoch: strings.Repeat("d", 32), Text: "hello"}
		if !request.Valid() {
			t.Fatal("invalid text fixture")
		}
		calls := 0
		b := &linuxAndroidBackend{run: func(_ context.Context, bin string, args ...string) ([]byte, error) {
			calls++
			if calls != 1 || bin != "/usr/bin/docker" || !slices.Equal(args, []string{"inspect", "--type", "container", p.Container}) {
				t.Fatal("unexpected command on an unreviewed image")
			}
			return json.Marshal([]androidContainer{c})
		}}
		if _, err := b.Action(t.Context(), p, request, binding, strings.Repeat("b", 32)); err != errAndroid || calls != 1 {
			t.Fatal("unexpected text attempt on an unreviewed image")
		}
	}
}

func TestAndroidActionRejectsSameIDRestartBeforeMutation(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	c.State.StartedAt = "2026-11-15T10:00:00Z"
	epoch, e := androidContainerEpoch(c)
	if e != nil {
		t.Fatal(e)
	}
	binding := androidops.Binding{Version: 2, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, ProfileSHA256: q.ProfileSHA256, ContainerID: c.ID, ContainerEpoch: epoch}
	request := androidops.Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "launch", Binding: &binding, Package: "org.example.app"}
	for _, change := range []string{"pid", "start", "invalid"} {
		t.Run(change, func(t *testing.T) {
			restarted := c
			switch change {
			case "pid":
				restarted.State.Pid++
			case "start":
				restarted.State.StartedAt = "2026-11-15T11:00:00Z"
			case "invalid":
				restarted.State.StartedAt = ""
			}
			calls := 0
			b := &linuxAndroidBackend{run: func(_ context.Context, bin string, args ...string) ([]byte, error) {
				calls++
				if len(args) == 0 || args[0] != "inspect" {
					t.Fatal("mutation reached")
				}
				return json.Marshal([]androidContainer{restarted})
			}}
			for _, action := range []string{"launch", "uninstall", "text"} {
				request.Action = action
				calls = 0
				if _, e := b.Action(context.Background(), p, request, binding, strings.Repeat("b", 32)); e == nil {
					t.Fatal("restart accepted", action)
				}
				if calls != 1 {
					t.Fatal("unexpected side effects", action, calls)
				}
			}
		})
	}
}

func TestAndroidLogFixedCommandBoundsAndRestart(t *testing.T) {
	for _, failure := range []string{"", "before", "after", "command", "invalid", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			checks, calls := 0, 0
			check := func() error {
				checks++
				if failure == "before" || failure == "after" && checks == 2 {
					return errAndroid
				}
				return nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			run := func(c context.Context, bin string, args ...string) ([]byte, error) {
				calls++
				if bin != "/usr/bin/docker" || strings.Join(args, " ") != "exec pinned-container /system/bin/logcat -b main -d -t 64 -v brief" {
					t.Fatal(bin, args)
				}
				deadline, ok := c.Deadline()
				if !ok || time.Until(deadline) > 5*time.Second {
					t.Fatal("missing bound")
				}
				if failure == "command" {
					return nil, errAndroid
				}
				if failure == "invalid" {
					return []byte{255}, nil
				}
				if failure == "canceled" {
					cancel()
				}
				return []byte(strings.Repeat("€", 600)), nil
			}
			log, truncated, e := readAndroidLog(ctx, run, "pinned-container", check)
			if failure == "" {
				if e != nil || !truncated || len(log) > androidops.MaxLogBytes || !utf8.ValidString(log) {
					t.Fatal(len(log), truncated, e)
				}
			} else if e == nil || log != "" {
				t.Fatal("failure exposed log", failure)
			}
			if failure == "before" && calls != 0 {
				t.Fatal("ran after stale binding")
			}
			if failure == "canceled" && !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
		})
	}
}

func TestAndroidUninstallProtectsSystemAndVerifiesAbsence(t *testing.T) {
	for _, failure := range []string{"", "missing", "substring", "system", "query", "uninstall", "remains", "after-query"} {
		t.Run(failure, func(t *testing.T) {
			mutations := 0
			calls := 0
			pkg := "org.example.app"
			run := func(args ...string) ([]byte, error) {
				calls++
				cmd := strings.Join(args, " ")
				switch cmd {
				case "pm list packages -3 --user 0 " + pkg:
					if failure == "missing" {
						return nil, nil
					}
					if failure == "substring" {
						return []byte("package:" + pkg + ".other\n"), nil
					}
					return []byte("package:" + pkg + "\n"), nil
				case "pm list packages -s --user 0 " + pkg:
					if failure == "system" {
						return []byte("package:" + pkg + "\n"), nil
					}
					if failure == "query" {
						return nil, errAndroid
					}
					return []byte("package:" + pkg + ".system\n"), nil
				case "cmd package uninstall --user 0 " + pkg:
					mutations++
					if failure == "uninstall" {
						return []byte("Failure [blocked]"), nil
					}
					return []byte("Success\n"), nil
				case "pm list packages --user 0 " + pkg:
					if failure == "remains" {
						return []byte("package:" + pkg + "\n"), nil
					}
					if failure == "after-query" {
						return nil, errAndroid
					}
					return []byte("package:" + pkg + ".other\n"), nil
				default:
					t.Fatal("unexpected argv", args)
					return nil, errAndroid
				}
			}
			err := uninstallAndroidPackage(run, pkg)
			if (err == nil) != (failure == "") {
				t.Fatal(failure, err)
			}
			if (failure == "missing" || failure == "substring" || failure == "system" || failure == "query") && mutations != 0 {
				t.Fatal("unsafe uninstall")
			}
			if mutations > 1 || calls > 4 {
				t.Fatal("retry or unbounded calls")
			}
		})
	}
}

// Android 14 includes resolver metadata with --brief. Only a single matching
// component may reach the explicit, user-scoped am start command.
func TestAndroidLaunchResolvedComponent(t *testing.T) {
	const pkg = "org.example.app"
	const component = pkg + "/.MainActivity"
	const resolved = component + "\n"
	const success = "Starting: Intent { cmp=" + component + " }\nStatus: ok\nLaunchState: COLD\nActivity: " + resolved + "TotalTime: 342\nWaitTime: 353\nComplete\n"

	p, q := androidFixture()
	c := androidTestContainer(q, p)
	c.State.StartedAt = "2026-11-15T10:00:00Z"
	epoch, err := androidContainerEpoch(c)
	if err != nil {
		t.Fatal(err)
	}
	binding := androidops.Binding{Version: 2, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, ProfileSHA256: q.ProfileSHA256, ContainerID: c.ID, ContainerEpoch: epoch}
	request := androidops.Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "launch", Binding: &binding, Package: pkg}
	operation := strings.Repeat("b", 32)
	var shot bytes.Buffer
	if err := png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 720, 1280))); err != nil {
		t.Fatal(err)
	}

	resolve := []string{"exec", c.ID, "/system/bin/cmd", "package", "resolve-activity", "--components", "--user", "0", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", pkg}
	start := []string{"exec", c.ID, "/system/bin/am", "start", "-W", "--user", "0", "-n", component}
	for _, tc := range []struct {
		name, resolution, confirmation string
		wantOK                         bool
	}{
		{"component", resolved, success, true},
		{"missing", "No activity found\n", "", false},
		{"malformed", pkg + "/.MainActivity --user 10\n", "", false},
		{"metadata", "priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\n" + resolved, "", false},
		{"multiple", resolved + resolved, "", false},
		{"extra-line", resolved + "\n", "", false},
		{"wrong-package", pkg + ".other/.MainActivity\n", "", false},
		{"wrong-activity", resolved, "Status: ok\nActivity: " + pkg + "/.Other\n", false},
		{"failed-status", resolved, "Status: timeout\nActivity: " + resolved, false},
		{"missing-status", resolved, "Activity: " + resolved + "Complete\n", false},
		{"partial", resolved, "Status: ok\nActivity: " + resolved, false},
		{"duplicate-end", resolved, success + "Complete\n", false},
		{"duplicate-activity", resolved, "Activity: " + pkg + "/.Other\n" + success, false},
		{"contradictory-status", resolved, "Status: timeout\n" + success, false},
		{"prefixed-fields", resolved, "OtherStatus: ok\nOtherActivity: " + resolved + "Complete\n", false},
		{"trailing-output", resolved, success + "Error: failed\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &linuxAndroidBackend{
				storage: func([]byte) error { return nil },
				screen:  func(context.Context) ([]byte, error) { return shot.Bytes(), nil },
				read: func(path string) ([]byte, error) {
					switch path {
					case "/proc/self/mountinfo":
						return []byte(androidTestMounts), nil
					case "/proc/42/mountinfo":
						return []byte("1 0 0:1 / / rw - overlay overlay rw,upperdir=/data/runtime/docker/overlay2/a/diff,workdir=/data/runtime/docker/overlay2/a/work\n2 1 8:16 /android /data rw - ext4 /dev/vdb rw\n"), nil
					default:
						t.Fatal("unexpected read", path)
						return nil, errAndroid
					}
				},
			}
			resolves, starts := 0, 0
			b.run = func(_ context.Context, bin string, args ...string) ([]byte, error) {
				switch {
				case bin == "/usr/bin/docker" && slices.Equal(args, []string{"inspect", "--type", "container", p.Container}):
					return json.Marshal([]androidContainer{c})
				case bin == "/usr/bin/docker" && slices.Equal(args, []string{"exec", c.ID, "/system/bin/getprop", "sys.boot_completed"}),
					bin == "/usr/bin/adb" && slices.Equal(args, []string{"-s", "127.0.0.1:5555", "shell", "getprop", "sys.boot_completed"}):
					return []byte("1"), nil
				case bin == "/usr/bin/docker" && slices.Equal(args, []string{"exec", c.ID, "/system/bin/service", "check", "activity"}):
					return []byte("Service activity: found"), nil
				case bin == "/usr/bin/ss" && slices.Equal(args, []string{"-H", "-ltn"}):
					return []byte(androidTestListeners), nil
				case bin == "/usr/bin/adb" && slices.Equal(args, []string{"-s", "127.0.0.1:5555", "shell", "wm", "size"}):
					return []byte("Physical size: 720x1280"), nil
				case bin == "/usr/bin/docker" && slices.Equal(args, resolve):
					resolves++
					return []byte(tc.resolution), nil
				case bin == "/usr/bin/docker" && slices.Equal(args, start):
					starts++
					if resolves != 1 || starts != 1 || tc.confirmation == "" {
						t.Fatal("unexpected launch")
					}
					return []byte(tc.confirmation), nil
				default:
					t.Fatal("unexpected command", bin, args)
					return nil, errAndroid
				}
			}
			got, err := b.Action(t.Context(), p, request, binding, operation)
			if resolves != 1 || (starts == 1) != (tc.confirmation != "") {
				t.Fatal("unexpected command counts", resolves, starts)
			}
			if tc.wantOK {
				if err != nil || got.Activity != component || !got.ValidFor(request, operation) {
					t.Fatal("unconfirmed launch", got, err)
				}
			} else if err != errAndroid || got.Package != "" || got.Activity != "" {
				t.Fatal("accepted invalid launch", got, err)
			}
		})
	}
}
