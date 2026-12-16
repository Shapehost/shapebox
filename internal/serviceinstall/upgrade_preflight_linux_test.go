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

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// M5-06/M7-02 upgrade preflight: the installer refuses to install a runtime
// stack over a workspace where a suspended RAM checkpoint (or any unverified
// checkpoint history) depends on the host, with a typed error and no bypass.
func TestRuntimeUpgradePreflightRefusesCheckpointDependency(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	fixture := func(t *testing.T) (string, string) {
		root, e := os.MkdirTemp("/run", "shapebox-upgrade-preflight-")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		owner := filepath.Join(root, "fleet", strings.Repeat("a", 32))
		if e = os.MkdirAll(owner, 0700); e != nil {
			t.Fatal(e)
		}
		return root, owner
	}
	write := func(t *testing.T, dir, name, body string) {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	ctx := context.Background()
	if e := runtimeUpgradePreflight(ctx, "/run/shapebox-upgrade-preflight-missing-"+strings.Repeat("0", 16)); e != nil {
		t.Fatal("absent workspace refused", e)
	}
	root, _ := fixture(t)
	if e := runtimeUpgradePreflight(ctx, root); e != nil {
		t.Fatal("drained workspace refused", e)
	}
	for name, setup := range map[string]func(owner string){
		"suspended_journal": func(owner string) {
			write(t, filepath.Join(owner, "persistent-checkpoints"), strings.Repeat("b", 32)+".intent.json", `{"version":1}`)
		},
		"retained_memory": func(owner string) {
			write(t, filepath.Join(owner, "checkpoint-artifacts", strings.Repeat("c", 32)), "memory.bin", "ram")
		},
		"empty_checkpoint_family": func(owner string) {
			if e := os.Mkdir(filepath.Join(owner, "checkpoint-captures"), 0700); e != nil {
				t.Fatal(e)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, owner := fixture(t)
			setup(owner)
			e := runtimeUpgradePreflight(ctx, root)
			if !errors.Is(e, ErrUpgradeCheckpointDependency) || errors.Is(e, ErrUpgradeRuntimeNotDrained) {
				t.Fatal("checkpoint dependency not refused as typed", e)
			}
		})
	}
	t.Run("undrained_runtime", func(t *testing.T) {
		root, owner := fixture(t)
		write(t, filepath.Join(owner, "runs"), "run.json", `{}`)
		if e := runtimeUpgradePreflight(ctx, root); !errors.Is(e, ErrUpgradeRuntimeNotDrained) || errors.Is(e, ErrUpgradeCheckpointDependency) {
			t.Fatal("undrained runtime not refused as typed", e)
		}
	})
}

func TestUpgradePreflightPinsSmokeProfile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, err := os.MkdirTemp("/run", "sb-upgrade-pin-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ws := filepath.Join(dir, "workspace")
	if err := os.Mkdir(ws, 0700); err != nil {
		t.Fatal(err)
	}
	profile := hostruntime.Profile{Version: 1, Workspace: ws, UID: 61001, GID: 61001}
	for name, artifact := range map[string]*hostruntime.Artifact{
		"fc": &profile.Firecracker, "jailer": &profile.Jailer, "kernel": &profile.Kernel,
		"root": &profile.RootFS, "data": &profile.DataDisk,
	} {
		artifact.Path = filepath.Join(dir, name)
		artifact.SHA256 = hash([]byte(name))
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	plan := Plan{Config: Config{SmokeProfileFile: path}, SmokeProfile: &Pin{Path: path, SHA256: hash(raw)}}
	if err := upgradePreflight(t.Context(), plan); err != nil {
		t.Fatal("matching profile with drained workspace", err)
	}
	// The profile still decodes identically, but its source pin has changed.
	if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := upgradePreflight(t.Context(), plan); err == nil {
		t.Fatal("accepted changed smoke profile")
	}
}
