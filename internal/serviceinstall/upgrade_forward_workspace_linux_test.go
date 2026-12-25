package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestUpgradeForwardWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, name := range []string{
		"unsafe in revalidate", "symlink in revalidate", "replace during check", "stable", "checkpoint", "runtime", "runtime changed service", "late service", "late runtime", "cancelled", "cancel before drain", "cancel in revalidate",
		"runtime cleared during check", "runtime became checkpoint", "stable runtime", "stable checkpoint",
		"grant expired during check", "grant expired in revalidate",
		"profile before drain", "binding before drain", "workspace before drain",
		"checkpoint changed service", "late checkpoint", "runtime during final check", "checkpoint during final check",
		"profile in revalidate", "binding in revalidate", "workspace in revalidate",
		"injected drain", "missing revalidate", "missing run", "missing runtime", "missing pin", "bad digest", "missing workspace", "missing binding",
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/run", "sb-forward-workspace-")
			journalOK(t, err)
			defer os.RemoveAll(dir)
			write := func(path string, b []byte) {
				t.Helper()
				journalOK(t, os.MkdirAll(filepath.Dir(path), 0700))
				journalOK(t, os.WriteFile(path, b, 0600))
			}
			artifact := func(name string) hostruntime.Artifact {
				return hostruntime.Artifact{Path: filepath.Join(dir, name), SHA256: strings.Repeat("a", 64)}
			}
			ws := filepath.Join(dir, "workspace")
			path := filepath.Join(dir, "config", "smoke-profile.json")
			binding := filepath.Join(ws, "runtime-base-profile.json")
			shape := runtimeprofile.Legacy()
			profile := upgradeJSON(t, hostruntime.Profile{
				Version: 1, Workspace: ws, UID: 61003, GID: 61003, CgroupRoot: hostruntime.DelegatedCgroupRoot,
				RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
				Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("kernel"), RootFS: artifact("root"), DataDisk: artifact("data"),
			})
			bound := upgradeJSON(t, map[string]any{"version": 1, "profile_sha256": hash(profile)})
			write(path, profile)
			write(binding, bound)
			limits := hostruntime.FleetLimits{UIDBase: 710000, GIDBase: 720000, MemoryMiB: 4096, DiskMiB: 4096, VCPUs: 2}
			operator := filepath.Join(dir, "absent-input.json")
			installed := Plan{
				Config:       Config{Runtime: &RuntimeConfig{Capacity: limits}, SmokeProfileFile: operator},
				SmokeProfile: &Pin{Path: operator, SHA256: hash(profile)},
			}
			// Creating a nested run leaves the pinned workspace stamp unchanged.
			// Only a second drain scan can detect it after the generation check.
			runs := filepath.Join(ws, "runs")
			journalOK(t, os.Mkdir(runs, 0700))
			checkpoint := func() {
				write(filepath.Join(ws, "fleet", strings.Repeat("b", 32), "checkpoint-artifacts", strings.Repeat("c", 32), "memory.bin"), []byte("held"))
			}
			if strings.Contains(name, "checkpoint") {
				journalOK(t, os.Mkdir(filepath.Join(ws, "fleet"), 0700))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			expired := false
			change := func() {
				t.Helper()
				switch strings.Fields(name)[0] {
				case "unsafe":
					journalOK(t, os.Chmod(filepath.Dir(path), 0777))
				case "symlink":
					parent := filepath.Dir(path)
					journalOK(t, os.Rename(parent, parent+".old"))
					journalOK(t, os.Symlink(parent+".old", parent))
				case "profile":
					write(path+".new", profile)
					journalOK(t, os.Rename(path+".new", path))
				case "binding":
					write(binding+".new", bound)
					journalOK(t, os.Rename(binding+".new", binding))
				case "workspace":
					journalOK(t, os.Rename(ws, ws+".old"))
					write(binding, bound)
					journalOK(t, os.Mkdir(runs, 0700))
				case "grant":
					expired = true
				case "cancel":
					cancel()
				}
			}
			var calls []string
			w := upgradeFreezeWindow{revalidate: func(context.Context) error {
				calls = append(calls, "revalidate")
				if strings.HasSuffix(name, " in revalidate") {
					change()
				}
				if name == "late checkpoint" {
					checkpoint()
				}
				if name == "late runtime" {
					write(filepath.Join(runs, "run.json"), []byte("{}"))
				}
				return nil
			}}
			run := func(window upgradeFreezeWindow) error {
				if name == "replace during check" {
					return window.check(ctx)
				}
				calls = append(calls, "drain")
				if window.drained == nil || window.revalidate == nil {
					t.Fatal("missing bound callbacks")
				}
				if strings.HasSuffix(name, " before drain") {
					change()
				}
				switch name {
				case "runtime", "runtime changed service", "runtime cleared during check", "runtime became checkpoint", "stable runtime":
					write(filepath.Join(runs, "run.json"), []byte("{}"))
				case "checkpoint", "checkpoint changed service", "stable checkpoint":
					checkpoint()
				}
				if err := window.drained(ctx); err != nil {
					return err
				}
				return window.revalidate(ctx)
			}
			want := ErrRecoveryRequired
			wantCalls := ""
			switch name {
			case "grant expired during check", "grant expired in revalidate":
				wantCalls = "drain grant check grant"
				if name == "grant expired in revalidate" {
					wantCalls += " revalidate grant"
				}
				w.control = &upgradeFreezerControl{barrier: func(step context.Context, forward bool) error {
					if !forward || step.Err() != nil {
						t.Fatal("expected a live forward grant check")
					}
					calls = append(calls, "grant")
					if expired {
						return ErrRecoveryRequired
					}
					return nil
				}}
				w.check = func(context.Context) error {
					calls = append(calls, "check")
					if name == "grant expired during check" {
						expired = true
					}
					return nil
				}
			case "stable":
				want = nil
				wantCalls = "drain revalidate"
			case "checkpoint":
				want = ErrUpgradeCheckpointDependency
				wantCalls = "drain"
			case "runtime":
				want = ErrUpgradeRuntimeNotDrained
				wantCalls = "drain"
			case "cancel before drain", "profile before drain", "workspace before drain", "binding before drain":
				wantCalls = "drain"
			case "runtime during final check", "checkpoint during final check":
				wantCalls = "drain check revalidate check"
				w.check = func(context.Context) error {
					calls = append(calls, "check")
					if len(calls) == 4 {
						if name == "runtime during final check" {
							write(filepath.Join(runs, "run.json"), []byte("{}"))
						} else {
							checkpoint()
						}
					}
					return nil
				}
			case "runtime cleared during check", "runtime became checkpoint", "stable runtime", "stable checkpoint":
				wantCalls = "drain check"
				if name == "stable runtime" {
					want = ErrUpgradeRuntimeNotDrained
				} else if name == "stable checkpoint" {
					want = ErrUpgradeCheckpointDependency
				}
				w.check = func(context.Context) error {
					calls = append(calls, "check")
					if name == "runtime cleared during check" || name == "runtime became checkpoint" {
						journalOK(t, os.Remove(filepath.Join(runs, "run.json")))
						if name == "runtime became checkpoint" {
							checkpoint()
						}
					}
					return nil
				}
			case "checkpoint changed service", "runtime changed service", "late service":
				wantCalls = "drain check"
				if name == "late service" {
					wantCalls = "drain check revalidate check"
				}
				w.check = func(context.Context) error {
					calls = append(calls, "check")
					if name == "late service" && len(calls) == 2 {
						return nil
					}
					return ErrRecoveryRequired
				}
			case "replace during check":
				w.check = func(context.Context) error {
					calls = append(calls, "check")
					write(path+".new", profile)
					journalOK(t, os.Rename(path+".new", path))
					return nil
				}
				wantCalls = "check"
			case "late checkpoint", "unsafe in revalidate", "symlink in revalidate", "late runtime", "cancel in revalidate", "profile in revalidate", "workspace in revalidate", "binding in revalidate":
				wantCalls = "drain revalidate"
			case "cancelled":
				cancel()
			case "injected drain":
				w.drained = func(context.Context) error { return nil }
			case "missing revalidate":
				w.revalidate = nil
			case "missing run":
				run = nil
			case "missing runtime":
				installed.Config.Runtime = nil
			case "missing pin":
				installed.SmokeProfile = nil
			case "bad digest":
				installed.SmokeProfile.SHA256 = hash(nil)
			case "missing workspace":
				journalOK(t, os.Rename(ws, ws+".old"))
			case "missing binding":
				journalOK(t, os.Remove(binding))
			}
			err = withForwardWorkspace(ctx, installed, path, w, run)
			if !errors.Is(err, want) || strings.Join(calls, " ") != wantCalls ||
				errors.Is(err, ErrUpgradeCheckpointDependency) != (want == ErrUpgradeCheckpointDependency) ||
				errors.Is(err, ErrUpgradeRuntimeNotDrained) != (want == ErrUpgradeRuntimeNotDrained) {
				t.Fatalf("got %v and %v, want %v and %q", err, calls, want, wantCalls)
			}
			if name == "missing workspace" || name == "missing binding" {
				if _, err := os.Lstat(binding); !os.IsNotExist(err) {
					t.Fatal("created a missing workspace binding", err)
				}
			}
		})
	}
}
