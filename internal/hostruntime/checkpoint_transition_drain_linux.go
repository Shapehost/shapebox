//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"sort"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// transitionCleanupPlansExpected admits only the exact-inode plans that the
// transition cleanup's collectors write (checkpointRemoveCapture for every
// suspended capture, checkpointRemoveBacking for every resumed, transition
// resumed or unacknowledged terminated runtime). A collector writes a plan only
// when its directory existed, so a plan may be absent; one that is present must
// be exactly the plan for its directory and artifacts.
func transitionCleanupPlansExpected(ctx context.Context, workspace string, g checkpointProjection) error {
	type expectedPlan struct {
		relative  string
		artifacts map[string]checkpoint.Artifact
		mode      uint32
	}
	expected := map[string]expectedPlan{}
	add := func(relative string, a map[string]checkpoint.Artifact, mode uint32) {
		expected[snapshotHash(relative)+".json"] = expectedPlan{relative, a, mode}
	}
	backing := func(id string, m checkpoint.Manifest) {
		add(filepath.Join("persistent-disks", id, "jails", "firecracker", id, "root"), map[string]checkpoint.Artifact{"checkpoint-memory.bin": m.Artifacts.Memory, "checkpoint-state.bin": m.Artifacts.State}, 0444)
	}
	for _, s := range g.suspended {
		m := s.Manifest
		add(filepath.Join("checkpoint-captures", m.CheckpointID), map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: m.Artifacts.Memory, checkpoint.StateFileName: m.Artifacts.State}, 0600)
	}
	for id, r := range g.resumed {
		backing(id, r.Command.Manifest)
	}
	for id, r := range g.transitionResumed {
		backing(id, r.Command.Manifest)
	}
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged != nil {
			backing(id, r.Command.Resume.Manifest)
		}
	}
	dir := filepath.Join(workspace, "checkpoint-cleanup-files")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	}
	allowed := map[string]bool{}
	for name := range expected {
		allowed[name] = true
	}
	if err := checkpointCleanupInventory(workspace, "checkpoint-cleanup-files", allowed); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return err
		}
		want := expected[entry.Name()]
		raw, err := readCheckpointCleanupFile(filepath.Join(dir, entry.Name()))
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
	return nil
}
