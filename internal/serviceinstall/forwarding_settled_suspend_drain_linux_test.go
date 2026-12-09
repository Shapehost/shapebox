//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestSettledSuspendDrainFixture is run by the protected hostruntime fixture
// TestSettledSuspendOwnerDrain (CKP-105 S5a): an installed root whose owner
// had a suspend fail after its intent and aborted back to running, then was
// stopped (and possibly deleted) by the production paths. The drain walk,
// which m3teardown, m5teardown, nodeteardown and shapebox node network-recover
// all call, accepts it as an ordinary owner, and refuses anything beside the
// settled closure. With AGENTS_CLOUD_SETTLED_DRAIN_CHECKPOINT "-" the owner
// has no abort (the control).
func TestSettledSuspendDrainFixture(t *testing.T) {
	root := os.Getenv("AGENTS_CLOUD_SETTLED_DRAIN_ROOT")
	owner := os.Getenv("AGENTS_CLOUD_SETTLED_DRAIN_OWNER")
	checkpointID := os.Getenv("AGENTS_CLOUD_SETTLED_DRAIN_CHECKPOINT")
	if root == "" {
		t.Skip("requires protected hostruntime fixture")
	}
	if !filepath.IsAbs(root) || !regexpOperation.MatchString(owner) || (checkpointID != "-" && !regexpOperation.MatchString(checkpointID)) {
		t.Fatal("invalid fixture")
	}
	ctx := context.Background()
	if err := drainedWorkspace(ctx, root); err != nil {
		t.Fatalf("drain walk refused the owner at egid %d: %v", os.Getegid(), err)
	}
	if err := runtimeUpgradePreflight(ctx, root); err != nil {
		t.Fatal("upgrade preflight refused the owner", err)
	}
	if checkpointID == "-" {
		return
	}
	workspace := filepath.Join(root, "fleet", owner)
	// Each look-alike refuses and the exact closure passes again.
	for name, change := range map[string]struct{ make, undo func() error }{
		"foreign journal record": {
			func() error {
				return os.WriteFile(filepath.Join(workspace, "persistent-checkpoints", owner+".suspended.json"), []byte("{}"), 0600)
			},
			func() error {
				return os.Remove(filepath.Join(workspace, "persistent-checkpoints", owner+".suspended.json"))
			},
		},
		"capture staging": {
			func() error { return os.MkdirAll(filepath.Join(workspace, "checkpoint-captures", checkpointID), 0700) },
			func() error { return os.Remove(filepath.Join(workspace, "checkpoint-captures", checkpointID)) },
		},
		"store entry": {
			func() error {
				return os.WriteFile(filepath.Join(workspace, "checkpoint-artifacts", checkpointID+".ownership.json"), []byte("{}"), 0600)
			},
			func() error {
				return os.Remove(filepath.Join(workspace, "checkpoint-artifacts", checkpointID+".ownership.json"))
			},
		},
		"collection family": {
			func() error { return os.Mkdir(filepath.Join(workspace, "checkpoint-collections"), 0700) },
			func() error { return os.Remove(filepath.Join(workspace, "checkpoint-collections")) },
		},
	} {
		if err := change.make(); err != nil {
			t.Fatal(name, err)
		}
		if err := drainedWorkspace(ctx, root); err == nil {
			t.Errorf("drain walk accepted %s", name)
		}
		if err := change.undo(); err != nil {
			t.Fatal(name, err)
		}
		if err := drainedWorkspace(ctx, root); err != nil {
			t.Fatalf("drain walk refused the restored owner after %s: %v", name, err)
		}
	}
	// Without its receipt the abort is unsettled: the walk refuses.
	receipt := filepath.Join(workspace, "persistent-checkpoints", "88888888888888888888888888888888.suspend-aborted.json")
	raw, err := os.ReadFile(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(receipt); err != nil {
		t.Fatal(err)
	}
	if err = drainedWorkspace(ctx, root); err == nil {
		t.Error("drain walk accepted an unsettled abort")
	}
	if err = os.WriteFile(receipt, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = drainedWorkspace(ctx, root); err != nil {
		t.Fatal("drain walk refused the restored receipt", err)
	}
	// Without graceful-shutdown records VerifyCompletedShutdownHistory never
	// runs, so the walk's own settled verifier is the only gate: the same
	// unsettled abort must still refuse.
	shutdown := filepath.Join(workspace, "persistent-shutdown")
	if _, err = os.Lstat(shutdown); err != nil {
		t.Fatal("fixture has no persistent-shutdown records", err)
	}
	aside := filepath.Join(filepath.Dir(root), filepath.Base(root)+".shutdown-aside")
	if err = os.Rename(shutdown, aside); err != nil {
		t.Fatal(err)
	}
	if err = drainedWorkspace(ctx, root); err != nil {
		t.Fatal("drain walk refused the settled owner without shutdown records", err)
	}
	if err = os.Remove(receipt); err != nil {
		t.Fatal(err)
	}
	if err = drainedWorkspace(ctx, root); err == nil {
		t.Error("drain walk accepted an unsettled abort without shutdown records")
	}
	if err = os.WriteFile(receipt, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(aside, shutdown); err != nil {
		t.Fatal(err)
	}
	if err = drainedWorkspace(ctx, root); err != nil {
		t.Fatal("drain walk refused the restored owner", err)
	}
}
