//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// M5-06/M7-02 upgrade preflight: the installer refuses to install a runtime
// stack over a workspace where a suspended RAM checkpoint (or any unverified
// checkpoint history) depends on the host, with a typed error and no bypass.
func TestRuntimeUpgradePreflightRefusesCheckpointDependency(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	fixture := func(t *testing.T) (string, string) {
		root, e := os.MkdirTemp("/run", "agents-cloud-upgrade-preflight-")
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
	if e := runtimeUpgradePreflight(ctx, "/run/agents-cloud-upgrade-preflight-missing-"+strings.Repeat("0", 16)); e != nil {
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
