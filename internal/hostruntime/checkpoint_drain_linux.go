//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"path/filepath"
	"sort"
)

func checkpointVerifyCleanupPlans(ctx context.Context, workspace string, g checkpointProjection) error {
	type expectedPlan struct {
		relative  string
		artifacts map[string]checkpoint.Artifact
		mode      uint32
	}
	expected := map[string]expectedPlan{}
	add := func(relative string, a map[string]checkpoint.Artifact, mode uint32) {
		expected[snapshotHash(relative)+".json"] = expectedPlan{relative, a, mode}
	}
	for _, s := range g.suspended {
		m := s.Manifest
		add(filepath.Join("checkpoint-captures", m.CheckpointID), map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: m.Artifacts.Memory, checkpoint.StateFileName: m.Artifacts.State}, 0600)
	}
	for id, r := range g.resumed {
		add(filepath.Join("persistent-disks", id, "jails", "firecracker", id, "root"), map[string]checkpoint.Artifact{"checkpoint-memory.bin": r.Command.Manifest.Artifacts.Memory, "checkpoint-state.bin": r.Command.Manifest.Artifacts.State}, 0444)
	}
	allowed := map[string]bool{}
	for name := range expected {
		allowed[name] = true
	}
	if err := checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-cleanup-files", allowed); err != nil {
		return err
	}
	for name, want := range expected {
		raw, err := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cleanup-files", name))
		if err != nil {
			return err
		}
		var plan checkpointCleanupFiles
		if decode(raw, &plan) != nil || plan.Version != 1 || plan.RelativeDirectory != want.relative || !plan.Directory.Valid() || len(plan.Files) != len(want.artifacts) {
			return ErrRecoveryRequired
		}
		names := make([]string, 0, len(want.artifacts))
		for n := range want.artifacts {
			names = append(names, n)
		}
		sort.Strings(names)
		for i, n := range names {
			f := plan.Files[i]
			if f.Name != n || f.Artifact != want.artifacts[n] || f.Mode != want.mode || !f.Object.Valid() {
				return ErrRecoveryRequired
			}
		}
	}
	return ctx.Err()
}
