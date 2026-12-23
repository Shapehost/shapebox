package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestUpgradeWorkspaceProbe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, name := range []string{
		"stable", "missing workspace", "missing binding", "wrong binding", "bad pin",
		"checkpoint", "unaccounted runtime", "cancelled", "probe failure",
		"late cancellation", "replace profile", "replace binding", "writable profile parent", "late checkpoint", "late nested runtime",
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/run", "sb-workspace-")
			journalOK(t, err)
			defer os.RemoveAll(dir)
			write := func(path string, raw []byte) {
				t.Helper()
				journalOK(t, os.MkdirAll(filepath.Dir(path), 0700))
				journalOK(t, os.WriteFile(path, raw, 0600))
			}
			artifact := func(name string) hostruntime.Artifact {
				return hostruntime.Artifact{Path: filepath.Join(dir, name), SHA256: strings.Repeat("a", 64)}
			}
			shape := runtimeprofile.Legacy()
			ws := filepath.Join(dir, "workspace")
			profile := hostruntime.Profile{
				Version: 1, Workspace: ws, UID: 61003, GID: 61003,
				RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), CgroupRoot: hostruntime.DelegatedCgroupRoot,
				Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("kernel"), RootFS: artifact("root"), DataDisk: artifact("data"),
			}
			raw := upgradeJSON(t, profile)
			path := filepath.Join(dir, "config", "smoke-profile.json")
			write(path, raw)
			// Only the installed copy is available during recovery.
			operator := filepath.Join(dir, "operator.json")
			limits := hostruntime.FleetLimits{UIDBase: 710000, GIDBase: 720000, MemoryMiB: 4096, DiskMiB: 4096, VCPUs: 2}
			installed := Plan{
				Config:       Config{Runtime: &RuntimeConfig{Capacity: limits}, SmokeProfileFile: operator},
				SmokeProfile: &Pin{Path: operator, SHA256: hash(raw)},
			}
			binding := filepath.Join(ws, "runtime-base-profile.json")
			bound := upgradeJSON(t, map[string]any{"version": 1, "profile_sha256": hash(raw)})
			write(binding, bound)
			checkpoint := func() {
				write(filepath.Join(ws, "checkpoint-artifacts", strings.Repeat("c", 32), "memory.bin"), []byte("held"))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantCalls := 0
			switch name {
			case "missing workspace":
				journalOK(t, os.Rename(ws, ws+".saved"))
			case "missing binding":
				journalOK(t, os.Remove(binding))
			case "wrong binding":
				write(binding, upgradeJSON(t, map[string]any{"version": 1, "profile_sha256": hash(nil)}))
			case "bad pin":
				installed.SmokeProfile.SHA256 = hash(nil)
			case "checkpoint":
				checkpoint()
			case "unaccounted runtime":
				write(filepath.Join(ws, "fleet", strings.Repeat("b", 32), "runs", "run.json"), []byte("{}"))
			case "late nested runtime":
				journalOK(t, os.Mkdir(filepath.Join(ws, "runs"), 0700))
				wantCalls = 1
			case "cancelled":
				cancel()
			default:
				wantCalls = 1
			}
			const pid = 8501
			calls := 0
			reply := localhelper.ProbeResponse{Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope,
				Snapshot: installer.Snapshot{Status: "Blocked", BootID: hiBootA, DataDir: dir, ObservedAt: time.Now().UTC()}}
			probe := func(ctx context.Context, gotPID int) (localhelper.ProbeResponse, error) {
				calls++
				if gotPID != pid || calls != 1 || ctx.Err() != nil {
					t.Fatal("unexpected probe", gotPID, calls)
				}
				switch name {
				case "probe failure":
					return reply, os.ErrPermission
				case "late cancellation":
					cancel()
				case "writable profile parent":
					// Keep every pinned inode unchanged while weakening the path.
					journalOK(t, os.Chmod(filepath.Dir(path), 0770))
				case "replace profile":
					write(path+".new", raw)
					journalOK(t, os.Rename(path+".new", path))
				case "replace binding":
					write(binding+".new", bound)
					journalOK(t, os.Rename(binding+".new", binding))
				case "late nested runtime":
					// Leave the workspace directory stamp unchanged. Only a
					// second drain scan can see a new run inside this directory.
					write(filepath.Join(ws, "runs", "run.json"), []byte("{}"))
				case "late checkpoint":
					checkpoint()
				}
				return reply, nil
			}
			got, err := probeStoppedWorkspace(ctx, installed, path, pid, probe)
			if calls != wantCalls {
				t.Fatalf("got %d probes, want %d: %v", calls, wantCalls, err)
			}
			if name == "stable" {
				if err != nil || !reflect.DeepEqual(got, reply) {
					t.Fatal("lost valid observation", err)
				}
			} else if err == nil || !reflect.DeepEqual(got, localhelper.ProbeResponse{}) {
				t.Fatal("expected refusal without an observation", err)
			}
			if name == "missing workspace" || name == "missing binding" {
				if _, err := os.Lstat(binding); !os.IsNotExist(err) {
					t.Fatal("review claimed the workspace", err)
				}
			}
		})
	}
}
