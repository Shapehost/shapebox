//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCollectedOwnerWithoutRestartLineage(t *testing.T) {
	p, result := checkpointDrainFixture(t)
	ctx := context.Background()
	src := result.Manifest.Source
	if src.StartOperationID != src.DiskOwnerOperationID || src.Generation != 1 {
		t.Fatal("expected a direct owner")
	}
	dir := filepath.Join(p.Workspace, "persistent-lineage")
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("fixture unexpectedly has lineage", err)
	}
	h, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace)
	if err != nil || len(h.Operations) != 2 || h.Operations[src.StartOperationID].CommandSHA256 != src.StartCommandSHA256 ||
		h.CheckpointResumed[src.StartOperationID] || len(h.CheckpointResumed) != 1 {
		t.Fatal("direct collection lost the owner or the resumed interval", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	again, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace)
	if err != nil || !reflect.DeepEqual(h, again) {
		t.Fatal("empty lineage changed direct collection", err)
	}
}

// Exercise the composition step after a cold recovery, an ordinary restart
// and two warm resumes. The source store and the restart phases are actual
// fixture records. The target's checkpoint intervals are synthetic.
func TestCollectedColdRestartAfterDiskRetirement(t *testing.T) {
	p, a := coldOriginManagerFixture(t)
	r := coldOriginRestartRecord(t, p, a)
	ctx := context.Background()
	if _, err := os.Lstat(filepath.Join(p.Workspace, "persistent-disks", a.ColdOperationID)); !os.IsNotExist(err) {
		t.Fatal("fixture retained predecessor disks", err)
	}
	var parent PersistentStatus
	if err := execRead(filepath.Join(p.Workspace, "persistent", a.ColdOperationID+".stopped.json"), &parent); err != nil || parent.StoppedAt == nil {
		t.Fatal(err)
	}
	expected := map[string]CheckpointDrainedOperation{
		a.ColdOperationID: {a.ColdCommandSHA256, r.ProfileSHA256, parent.StartedAt, *parent.StoppedAt},
	}
	g := checkpointProjection{suspends: map[string]SuspendCommand{}}
	resumed := map[string]bool{}
	at := r.PreparedAt
	for i, id := range []string{r.Spec.OperationID, strings.Repeat("6", 32), strings.Repeat("8", 32)} {
		hash := r.Spec.CommandSHA256
		if i > 0 {
			resumed[id] = true
			hash = strings.Repeat(id, 2)
		}
		expected[id] = CheckpointDrainedOperation{hash, r.ProfileSHA256, at, at.Add(time.Second)}
		if i < 2 {
			c, _, _ := checkpointCommandFixture()
			origin := *a
			c.ColdOrigin = &origin
			c.Source.DiskOwnerOperationID = a.ColdOperationID
			c.Source.StartOperationID = id
			c.Source.StartCommandSHA256 = hash
			c.Source.ProfileSHA256 = r.ProfileSHA256
			c.Source.Generation = r.Spec.Generation + int64(i)
			c.IssuedAt = at
			if i == 1 {
				c.CheckpointID = strings.Repeat("5", 32)
				c.Source.SuspendOperationID = strings.Repeat("9", 32)
			}
			if !c.Valid() {
				t.Fatal("invalid fixture suspend", i)
			}
			g.suspends[c.Source.SuspendOperationID] = c
		}
		at = at.Add(2 * time.Second)
	}
	verify := func() error {
		h := CheckpointDrainHistory{
			Operations:           map[string]CheckpointDrainedOperation{},
			CheckpointResumed:    resumed,
			DiskOwnerOperationID: a.ColdOperationID,
			ProfileSHA256:        r.ProfileSHA256,
		}
		for id, op := range expected {
			if id != a.ColdOperationID {
				h.Operations[id] = op
			}
		}
		err := addCollectedPredecessors(ctx, p.Workspace, g, CheckpointCleanupResult{CompletedAt: at}, &h)
		if err == nil && !reflect.DeepEqual(h.Operations, expected) {
			t.Fatal("intervals changed during composition")
		}
		return err
	}
	if err := verify(); err != nil {
		t.Fatal("complete history", err)
	}
	for _, name := range []string{
		r.Spec.OperationID + ".intent.json",
		r.Spec.OperationID + ".prepared.json",
		a.ColdOperationID + ".successor.json",
		a.ColdOperationID + ".retired.json",
		r.Spec.OperationID + ".launch.json",
	} {
		path := filepath.Join(p.Workspace, "persistent-lineage", name)
		held := filepath.Join(p.Workspace, name)
		if err := os.Rename(path, held); err != nil {
			t.Fatal(err)
		}
		if err := verify(); err == nil {
			t.Fatal("accepted missing", name)
		}
		if err := os.Rename(held, path); err != nil {
			t.Fatal(err)
		}
		if err := verify(); err != nil {
			t.Fatal("restored", name, err)
		}
	}
}
