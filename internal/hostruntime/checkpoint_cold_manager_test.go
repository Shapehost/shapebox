package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdClaimKeepsPartialOwnerHeld(t *testing.T) {
	m, a := prelaunchManagerFixture(t)
	r, e := m.abortCheckpoint(context.Background(), a, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return a.Resume.CurrentCompatibility, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	c, _ := coldRecoveryFixture()
	c.Abort = r
	c.Identity.MachineGeneration = r.Command.Resume.Identity.MachineGeneration + 1
	c.IssuedAt = r.CompletedAt.Add(time.Second)
	if !c.Valid() {
		t.Fatal("cold fixture")
	}
	before, e := readCheckpointProjection(context.Background(), m.p)
	if e != nil || before.active {
		t.Fatal(e)
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if e = writeExclusive(dir, a.Resume.Identity.OperationID+".cold-claim.json", c); e != nil {
		t.Fatal(e)
	}
	after, e := readCheckpointProjection(context.Background(), m.p)
	if e != nil || !after.active || after.diskMiB != before.diskMiB+c.Abort.Command.Resume.Manifest.Resources.DiskBudgetMiB() {
		t.Fatal("incomplete owner reservation lost", e)
	}
	if _, e = m.Resume(context.Background(), a.Resume); e == nil {
		t.Fatal("warm fallback after cold claim")
	}
	if _, e = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-cold-recovery")); !os.IsNotExist(e) {
		t.Fatal("source fabricated target", e)
	}
	// A second command cannot replace the immutable claim, even before target alias creation.
	other := c
	other.Identity.OperationID = strings.Repeat("2", 32)
	if !other.Valid() {
		t.Fatal("second successor fixture")
	}
	if e = writeExclusive(dir, a.Resume.Identity.OperationID+".cold-claim.json", other); e == nil {
		t.Fatal("claim overwritten")
	}
	again, e := readCheckpointProjection(context.Background(), m.p)
	if e != nil || again.coldClaims[a.Resume.Identity.OperationID].SHA256() != c.SHA256() {
		t.Fatal("claim changed", e)
	}
}

func TestCheckpointColdPreparedMetadataRequiresExactPair(t *testing.T) {
	c, r := coldRecoveryFixture()
	root := t.TempDir()
	dir := filepath.Join(root, "checkpoint-cold-recovery")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	m := c.Abort.Command.Resume.Manifest
	p := checkpointColdPrepared{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: r.Status.ProfileSHA256, Disks: checkpointColdDisks{Root: retainedDiskSeal{SHA256: m.Artifacts.Root.SHA256, Bytes: m.Artifacts.Root.Bytes, Device: 1, Inode: 2}, Data: retainedDiskSeal{SHA256: m.Artifacts.Data.SHA256, Bytes: m.Artifacts.Data.Bytes, Device: 1, Inode: 3}}}
	if e := writeExclusive(dir, "prepared.json", p); e != nil {
		t.Fatal(e)
	}
	if e := writeExclusive(dir, "launch.json", p); e != nil {
		t.Fatal(e)
	}
	if e := verifyColdPreparedMetadata(root, c, r.Status.ProfileSHA256); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"hash", "sameinode", "profile", "missing"} {
		t.Run(kind, func(t *testing.T) {
			q := p
			switch kind {
			case "hash":
				q.Disks.Data.SHA256 = strings.Repeat("a", 64)
			case "sameinode":
				q.Disks.Data = q.Disks.Root
			case "profile":
				q.ProfileSHA256 = strings.Repeat("a", 64)
			}
			for _, n := range []string{"prepared.json", "launch.json"} {
				if e := os.Remove(filepath.Join(dir, n)); e != nil {
					t.Fatal(e)
				}
				if kind != "missing" {
					if e := writeExclusive(dir, n, q); e != nil {
						t.Fatal(e)
					}
				}
			}
			if e := verifyColdPreparedMetadata(root, c, r.Status.ProfileSHA256); e == nil {
				t.Fatal("invalid launch accepted")
			}
			for _, n := range []string{"prepared.json", "launch.json"} {
				_ = os.Remove(filepath.Join(dir, n))
				if e := writeExclusive(dir, n, p); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestCheckpointColdDeletedHistoryRequiresBothOwners(t *testing.T) {
	m, a := prelaunchManagerFixture(t)
	abort, e := m.abortCheckpoint(context.Background(), a, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return a.Resume.CurrentCompatibility, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	c, r := coldRecoveryFixture()
	c.Abort = abort
	c.Identity.MachineGeneration = abort.Command.Resume.Identity.MachineGeneration + 1
	c.IssuedAt = abort.CompletedAt.Add(time.Second)
	r.Command = c
	r.Status.OperationID = c.Identity.OperationID
	r.Status.CommandSHA256 = c.SHA256()
	r.Status.StartedAt = c.IssuedAt.Add(time.Second)
	r.Runtime = checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.Abort.Command.Resume.Manifest.Compatibility.HostBootID)
	r.CurrentCompatibility = c.Abort.Command.Resume.Manifest.Compatibility
	r.CompletedAt = r.Status.StartedAt.Add(time.Second)
	if !r.ValidFor(c) {
		t.Fatal("cold result fixture")
	}
	sourceDir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if e = writeExclusive(sourceDir, a.Resume.Identity.OperationID+".cold-claim.json", c); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(sourceDir, a.Resume.Identity.OperationID+".cold-completed.json", r); e != nil {
		t.Fatal(e)
	}
	// Place both workspace owners under one protected fleet root, as production does.
	fleet, e := os.MkdirTemp(filepath.Dir(m.p.Workspace), ".cold-fleet-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(fleet) })
	target := filepath.Join(fleet, c.Identity.OperationID)
	if e = os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(target) })
	// The source fixture basename need not be its owner. Move it into that exact
	// immutable owner name and update only the test manager's path after all writes.
	expectedSource := filepath.Join(fleet, c.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID)
	if e = os.Rename(m.p.Workspace, expectedSource); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(expectedSource) })
	for _, d := range []string{"checkpoint-cold-recovery", "persistent", "persistent-deletions"} {
		if e = os.Mkdir(filepath.Join(target, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	dir := filepath.Join(target, "checkpoint-cold-recovery")
	manifest := c.Abort.Command.Resume.Manifest
	prepared := checkpointColdPrepared{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: r.Status.ProfileSHA256, Disks: checkpointColdDisks{Root: retainedDiskSeal{Bytes: manifest.Artifacts.Root.Bytes, SHA256: manifest.Artifacts.Root.SHA256, Device: 1, Inode: 2}, Data: retainedDiskSeal{Bytes: manifest.Artifacts.Data.Bytes, SHA256: manifest.Artifacts.Data.SHA256, Device: 1, Inode: 3}}}
	for n, v := range map[string]any{"intent.json": c, "prepared.json": prepared, "launch.json": prepared, "completed.json": r} {
		if e = writeExclusive(dir, n, v); e != nil {
			t.Fatal(e)
		}
	}
	stopped := r.Status
	stopped.State = "stopped"
	at := r.CompletedAt.Add(time.Second)
	stopped.StoppedAt = &at
	stopped.Evidence.CleanupVerified = true
	if e = writeExclusive(filepath.Join(target, "persistent"), c.Identity.OperationID+".stopped.json", stopped); e != nil {
		t.Fatal(e)
	}
	deleted := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.Identity.OperationID, DeleteOperationID: strings.Repeat("7", 32), CommandSHA256: c.SHA256(), ProfileSHA256: r.Status.ProfileSHA256, DeletedAt: at.Add(time.Second), DisksRemoved: true, RuntimeStopped: true}
	if !deleted.Valid() {
		t.Fatal("delete fixture")
	}
	if e = writeExclusive(filepath.Join(target, "persistent-deletions"), c.Identity.OperationID+".receipt.json", deleted); e != nil {
		t.Fatal(e)
	}
	if e = VerifyDeletedCheckpointColdHistory(context.Background(), target); e != nil {
		t.Fatal("valid cold deletion", e)
	}
	// Reintroduced private disks cannot hide behind complete metadata.
	if e = os.MkdirAll(filepath.Join(target, "persistent-disks", c.Identity.OperationID), 0700); e != nil {
		t.Fatal(e)
	}
	if e = VerifyDeletedCheckpointColdHistory(context.Background(), target); e == nil {
		t.Fatal("reintroduced disk owner accepted")
	}
	if e = os.RemoveAll(filepath.Join(target, "persistent-disks")); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(expectedSource, "persistent-checkpoints", a.Resume.Identity.OperationID+".cold-completed.json")); e != nil {
		t.Fatal(e)
	}
	if e = VerifyDeletedCheckpointColdHistory(context.Background(), target); e == nil {
		t.Fatal("missing source publication accepted")
	}
}
