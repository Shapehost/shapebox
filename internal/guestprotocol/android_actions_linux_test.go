//go:build linux

package guestprotocol

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/androidops"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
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
			if _, e := b.Action(context.Background(), p, request, binding, strings.Repeat("b", 32)); e == nil {
				t.Fatal("restart accepted")
			}
			if calls != 1 {
				t.Fatal("unexpected side effects", calls)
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
