//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
)

func TestUpgradePreflightFleetProfile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, err := os.MkdirTemp("/run", "sb-profile-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	write := func(path string, value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	digest := strings.Repeat("a", 64)
	artifact := func(name string) hostruntime.Artifact {
		return hostruntime.Artifact{Path: filepath.Join(dir, name), SHA256: digest}
	}
	shape := runtimeprofile.Legacy()
	shape.MemoryMiB = 1024
	base := hostruntime.Profile{
		Version: 1, Workspace: filepath.Join(dir, "desktop"), UID: 61003, GID: 61003,
		RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), CgroupRoot: hostruntime.DelegatedCgroupRoot,
		Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("kernel"), RootFS: artifact("root"), DataDisk: artifact("data"),
	}
	limits := hostruntime.FleetLimits{UIDBase: 710000, GIDBase: 720000, MemoryMiB: 4096, DiskMiB: 4096, VCPUs: 2}
	check := func(profile hostruntime.Profile, capacity hostruntime.FleetLimits) error {
		t.Helper()
		path := filepath.Join(dir, "profile.json")
		raw := write(path, profile)
		plan := Plan{Config: Config{Runtime: &RuntimeConfig{Capacity: capacity}, SmokeProfileFile: path}, SmokeProfile: &Pin{Path: path, SHA256: hash(raw)}}
		return upgradePreflight(context.Background(), plan)
	}
	mkdir := func(path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mkdir(base.Workspace)
	binding := filepath.Join(base.Workspace, "runtime-base-profile.json")
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	original := write(binding, map[string]any{"version": 1, "profile_sha256": hash(raw)})
	if err := check(base, limits); err != nil {
		t.Fatal("matching profile", err)
	}
	// Even an idle qualification lane holds the workspace lease for its
	// lifetime. Planning must inspect without acquiring the helper's lease.
	lease, err := os.Open(base.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := check(base, limits); err != nil {
		t.Fatal("matching profile under qualification lease", err)
	}
	changed := base
	changed.RootFS.SHA256 = strings.Repeat("b", 64)
	if err := check(changed, limits); !errors.Is(err, hostruntime.ErrProfileConflict) {
		t.Error("changed root passed workspace preflight", err)
	}
	checkpoint := filepath.Join(base.Workspace, "checkpoint-artifacts", strings.Repeat("c", 32))
	mkdir(checkpoint)
	write(filepath.Join(checkpoint, "memory.bin"), "held")
	if err := check(changed, limits); !errors.Is(err, ErrUpgradeCheckpointDependency) {
		t.Fatal("checkpoint dependency should take precedence", err)
	}
	if err := os.RemoveAll(filepath.Join(base.Workspace, "checkpoint-artifacts")); err != nil {
		t.Fatal(err)
	}
	legacy := base
	legacy.RuntimeProfile = nil
	legacy.RuntimeProfileSHA256 = ""
	if err := check(legacy, limits); !errors.Is(err, hostruntime.ErrProfileConflict) {
		t.Error("implicit shape over explicit workspace", err)
	}
	if got, err := os.ReadFile(binding); err != nil || string(got) != string(original) {
		t.Fatal("binding changed", err)
	}
	changed.Workspace = filepath.Join(dir, "minimal")
	mkdir(changed.Workspace)
	if err := check(changed, limits); err != nil {
		t.Fatal("fresh workspace", err)
	}
	if files, err := os.ReadDir(changed.Workspace); err != nil || len(files) != 0 {
		t.Fatal("preflight claimed fresh workspace", err)
	}
	mkdir(filepath.Join(changed.Workspace, "fleet"))
	if err := check(changed, limits); err != nil {
		t.Fatal("empty unbound fleet", err)
	}
	if _, err := os.Lstat(filepath.Join(changed.Workspace, "runtime-base-profile.json")); !os.IsNotExist(err) {
		t.Fatal("preflight claimed empty fleet", err)
	}
	legacy.Workspace = filepath.Join(dir, "legacy")
	owner := strings.Repeat("c", 32)
	fleet := filepath.Join(legacy.Workspace, "fleet")
	persistent := filepath.Join(fleet, owner, "persistent")
	mkdir(persistent)
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(fleet, owner+".json"), map[string]any{"version": 1, "operation_id": owner, "owner": owner, "command_sha256": digest, "runtime_uid": limits.UIDBase, "runtime_gid": limits.GIDBase, "network_mode": "isolated_no_nic", "profile_sha256": hash(raw)})
	now := time.Now().UTC()
	write(filepath.Join(persistent, owner+".stopped.json"), hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: owner, CommandSHA256: digest, ProfileSHA256: digest, State: "stopped", StartedAt: now.Add(-time.Minute), StoppedAt: &now, Evidence: hostruntime.Evidence{CleanupVerified: true}})
	if err := check(legacy, limits); err != nil {
		t.Fatal("matching drained legacy route", err)
	}
	changed.Workspace = legacy.Workspace
	if err := check(changed, limits); !errors.Is(err, hostruntime.ErrRecoveryRequired) {
		t.Error("explicit shape adopted legacy history")
	}
	other := limits
	other.UIDBase++
	if err := check(legacy, other); !errors.Is(err, hostruntime.ErrRecoveryRequired) {
		t.Error("moved UID range accepted")
	}
	legacy.DataDisk.SHA256 = strings.Repeat("d", 64)
	if err := check(legacy, limits); !errors.Is(err, hostruntime.ErrRecoveryRequired) {
		t.Error("existing route accepted a new data disk")
	}
}
