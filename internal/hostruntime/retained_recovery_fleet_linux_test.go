//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestRetainedRecoveryFleetNeverBootstrapsOrRebinds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected filesystem fixture")
	}
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		parent = "/root"
	}
	for _, kind := range []string{"valid", "absent_fleet", "absent_binding", "wrong_profile", "wrong_workspace_inode", "wrong_fleet_inode", "wrong_generation_shape", "foreign_entry"} {
		t.Run(kind, func(t *testing.T) {
			root, e := os.MkdirTemp(parent, ".retained-open-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(root)
			p := Profile{Version: 1, Workspace: root, UID: 61001, GID: 61001}
			dir := filepath.Join(root, "fleet")
			if e = os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			if e = writeExclusive(root, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(p)}); e != nil {
				t.Fatal(e)
			}
			rootInfo, _ := os.Stat(root)
			fleetInfo, _ := os.Stat(dir)
			rs := rootInfo.Sys().(*syscall.Stat_t)
			fs := fleetInfo.Sys().(*syscall.Stat_t)
			b := RetainedRecoveryBinding{Version: 1, NodeGenerationSHA256: strings.Repeat("a", 64), ProfileSHA256: profileHash(p), WorkspaceDevice: uint64(rs.Dev), WorkspaceInode: rs.Ino, FleetDevice: uint64(fs.Dev), FleetInode: fs.Ino}
			switch kind {
			case "absent_fleet":
				os.Remove(dir)
			case "absent_binding":
				os.Remove(filepath.Join(root, "runtime-base-profile.json"))
			case "wrong_profile":
				b.ProfileSHA256 = strings.Repeat("b", 64)
			case "wrong_workspace_inode":
				b.WorkspaceInode++
			case "wrong_fleet_inode":
				b.FleetInode++
			case "wrong_generation_shape":
				b.NodeGenerationSHA256 = ""
			case "foreign_entry":
				os.WriteFile(filepath.Join(dir, "unexpected.json"), []byte("{}"), 0600)
			}
			snapshot := func() map[string]string {
				out := map[string]string{}
				e := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
					if err != nil {
						return err
					}
					if info.IsDir() {
						out[path] = "directory"
					} else {
						raw, e := os.ReadFile(path)
						if e != nil {
							return e
						}
						out[path] = string(raw)
					}
					return nil
				})
				if e != nil {
					t.Fatal(e)
				}
				return out
			}
			before := snapshot()
			limits := FleetLimits{UIDBase: 900000000, GIDBase: 900000000, VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
			// This test isolates retained-opening effects; artifact validation itself
			// is unchanged and exercised by profile tests and installed preflight.
			f, e := openRetainedRecoveryFleet(context.Background(), p, limits, b, func(context.Context, Profile) error { return nil })
			if kind == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				if f.qualification != nil || len(f.managers) != 0 || f.runtimeLock == nil {
					t.Fatal("ordinary workers/lane or absent exclusive lock")
				}
				if _, e := openRetainedRecoveryFleet(context.Background(), p, limits, b, func(context.Context, Profile) error { return nil }); e == nil {
					t.Fatal("concurrent helper admitted")
				}
				if e = f.Close(); e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				f.Close()
				t.Fatal("invalid retained state accepted")
			}
			if !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("retained opening rewrote workspace")
			}
		})
	}
}

// TestRetainedRecoveryFleetRefusesRebootFencedRoot proves the historical
// recovery fleet honors a published reboot recovery fence once the helper
// binds the protected registry to its profile, and that the binding is what
// activates it: an unbound profile cannot observe the registry at all.
func TestRetainedRecoveryFleetRefusesRebootFencedRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected filesystem fixture")
	}
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		parent = "/root"
	}
	base, e := os.MkdirTemp(parent, ".retained-fence-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	if e = os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	root, state := filepath.Join(base, "root"), filepath.Join(base, "state")
	for _, dir := range []string{root, filepath.Join(root, "fleet"), state} {
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	p := Profile{Version: 1, Workspace: root, UID: 61001, GID: 61001}
	if e = writeExclusive(root, "runtime-base-profile.json", workspaceProfileBinding{1, profileHash(p)}); e != nil {
		t.Fatal(e)
	}
	rootInfo, _ := os.Stat(root)
	fleetInfo, _ := os.Stat(filepath.Join(root, "fleet"))
	rs, fs := rootInfo.Sys().(*syscall.Stat_t), fleetInfo.Sys().(*syscall.Stat_t)
	b := RetainedRecoveryBinding{Version: 1, NodeGenerationSHA256: strings.Repeat("a", 64), ProfileSHA256: profileHash(p), WorkspaceDevice: uint64(rs.Dev), WorkspaceInode: rs.Ino, FleetDevice: uint64(fs.Dev), FleetInode: fs.Ino}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	bound := WithRecoveryState(p, state, identity)
	limits := FleetLimits{UIDBase: 900000000, GIDBase: 900000000, VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
	open := func(p Profile) (*PersistentFleet, error) {
		return openRetainedRecoveryFleet(context.Background(), p, limits, b, func(context.Context, Profile) error { return nil })
	}
	f, e := open(bound)
	if e != nil {
		t.Fatal("unfenced registry", e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(state, rebootRootKey(root)), 0700); e != nil {
		t.Fatal(e)
	}
	if f, e = open(bound); e != ErrRecoveryRequired {
		if f != nil {
			f.Close()
		}
		t.Fatalf("fenced retained root opened for historical recovery: %v", e)
	}
	f, e = open(p)
	if e != nil {
		t.Fatal("unbound profile", e)
	}
	f.Close()
}
