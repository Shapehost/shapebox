//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"testing"
)

func coldAllocatedFixture(t *testing.T, runtimeIdentity ...bool) (*PersistentFleet, CheckpointColdDisposalCommand, Profile) {
	t.Helper()
	f, c, p, _ := coldAllocatedWithSeals(t, runtimeIdentity...)
	return f, c, p
}

func coldAllocatedWithSeals(t *testing.T, runtimeIdentity ...bool) (*PersistentFleet, CheckpointColdDisposalCommand, Profile, checkpointColdDisks) {
	t.Helper()
	f, c := coldDisposalFleetFixture(t, runtimeIdentity...)
	cold := c.Cold
	shape := cold.Abort.Command.Resume.Manifest.Resources
	v := fleetEntry{Version: 1, OperationID: cold.Identity.OperationID, Owner: cold.Identity.OperationID, CommandSHA256: cold.SHA256(), ProfileSHA256: profileHash(f.p), RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: 61002, RuntimeGID: 61002, NetworkMode: "isolated_no_nic"}
	if e := writeExclusive(f.dir, v.OperationID+".json", v); e != nil {
		t.Fatal(e)
	}
	p := f.publicationAbortProfile(v)
	if e := os.Mkdir(p.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	dir, e := checkpointDirectory(p.Workspace, "checkpoint-cold-recovery")
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, "intent.json", cold); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(f.dir, cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID)
	if e = writeExclusive(filepath.Join(source, "persistent-checkpoints"), cold.Abort.Command.Resume.Identity.OperationID+".cold-claim.json", cold); e != nil {
		t.Fatal(e)
	}
	disks, e := prepareCheckpointColdDisks(context.Background(), p, cold, filepath.Join(source, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	f.managers[v.OperationID] = &PersistentManager{p: p, ctx: context.Background()}
	return f, c, p, disks
}
func TestCheckpointColdDisposalRemovesAllocatedDisksAndReplays(t *testing.T) {
	f, c, p := coldAllocatedFixture(t)
	result, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c))
	if e != nil || !result.ValidFor(c) || !result.TargetAllocated {
		t.Fatal("allocated disposal", e)
	}
	if _, e = os.Lstat(filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID)); !os.IsNotExist(e) {
		t.Fatal("clone remains", e)
	}
	if _, e = VerifyDisposedCheckpointColdHistory(context.Background(), p.Workspace); e != nil {
		t.Fatal("disposed history", e)
	}
	// Simulate losing source completion after exact target receipt and removals.
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID)
	receipt := filepath.Join(source, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-disposed.json")
	if e = os.Remove(receipt); e != nil {
		t.Fatal(e)
	}
	replay, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c))
	if e != nil || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("lost completion replay", e)
	}
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, _, _, e := f.resourceUsage(entries)
	if e != nil || active != 0 {
		t.Fatal("disposed target still active", active, e)
	}
}
func TestCheckpointColdDisposalUnknownLaunchAndSubstitutionHeld(t *testing.T) {
	for _, kind := range []string{"launch", "ordinary_intent", "inode", "unrecorded", "foreign", "mode", "gid"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p := coldAllocatedFixture(t)
			dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
			disk := filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, "jails", "firecracker", c.Cold.Identity.OperationID, "root", checkpoint.RootFileName)
			switch kind {
			case "launch":
				if e := writeExclusive(dir, "launch.json", map[string]string{"uncertain": "retain"}); e != nil {
					t.Fatal(e)
				}
			case "ordinary_intent":
				if e := os.Mkdir(filepath.Join(p.Workspace, "persistent"), 0700); e != nil {
					t.Fatal(e)
				}
			case "inode":
				if e := os.Rename(disk, disk+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(disk, []byte("replacement"), 0600); e != nil {
					t.Fatal(e)
				}
			case "unrecorded":
				if e := os.Remove(filepath.Join(dir, checkpoint.RootFileName+".created.json")); e != nil {
					t.Fatal(e)
				}
			case "foreign":
				if e := os.WriteFile(filepath.Join(filepath.Dir(disk), "foreign"), []byte("retain"), 0600); e != nil {
					t.Fatal(e)
				}
			case "gid":
				if e := os.Chown(disk, int(p.UID), 65000); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e := os.Chmod(disk, 0644); e != nil {
					t.Fatal(e)
				}
			}
			before := probeTree(t, p.Workspace)
			if _, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c)); e == nil {
				t.Fatal("unsafe disposal")
			}
			after := probeTree(t, p.Workspace)
			if snapshotHash(before) != snapshotHash(after) {
				t.Fatal("rejected proof mutated target")
			}
		})
	}
}

func TestCheckpointColdDisposalResumesPinnedUnlinkPrefix(t *testing.T) {
	for _, cut := range []string{"first_file", "root_directory", "substituted_parent"} {
		t.Run(cut, func(t *testing.T) {
			f, c, p := coldAllocatedFixture(t)
			sourceDir := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints")
			if e := writeExclusive(sourceDir, c.Cold.Identity.OperationID+".cold-disposal-intent.json", c); e != nil {
				t.Fatal(e)
			}
			plan, e := validateColdAllocation(p, c.Cold)
			if e != nil {
				t.Fatal(e)
			}
			if e = inspectColdDisposalFiles(p, c.Cold, plan, false); e != nil {
				t.Fatal(e)
			}
			dir, e := checkpointDirectory(p.Workspace, "checkpoint-cold-disposal")
			if e != nil {
				t.Fatal(e)
			}
			if e = writeExclusive(dir, "plan.json", plan); e != nil {
				t.Fatal(e)
			}
			root := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(c.Cold.Identity.OperationID)...))
			if e = os.Remove(filepath.Join(root, checkpoint.RootFileName)); e != nil {
				t.Fatal(e)
			}
			if cut != "first_file" {
				if e = os.Remove(filepath.Join(root, checkpoint.DataFileName)); e != nil {
					t.Fatal(e)
				}
				if e = os.Remove(root); e != nil {
					t.Fatal(e)
				}
			}
			if cut == "substituted_parent" {
				parent := filepath.Dir(root)
				if e = os.Rename(parent, parent+"-retain"); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(parent, 0700); e != nil {
					t.Fatal(e)
				}
				before := probeTree(t, p.Workspace)
				if _, e = f.disposeCheckpointCold(context.Background(), c, disposalObserve(c)); e == nil {
					t.Fatal("substituted surviving parent accepted")
				}
				if snapshotHash(before) != snapshotHash(probeTree(t, p.Workspace)) {
					t.Fatal("substituted parent modified")
				}
				return
			}
			result, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c))
			if e != nil || !result.ValidFor(c) {
				t.Fatal("resume unlink prefix", e)
			}
			if _, e = VerifyDisposedCheckpointColdHistory(context.Background(), p.Workspace); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestCheckpointColdDisposalRepairsCompletedWinnerWithoutLaunching(t *testing.T) {
	f, c, p := coldAllocatedFixture(t)
	allocation, e := validateColdAllocation(p, c.Cold)
	if e != nil || len(allocation.Files) != 2 {
		t.Fatal(e)
	}
	prepared := checkpointColdPrepared{Version: 1, CommandSHA256: c.Cold.SHA256(), ProfileSHA256: profileHash(p)}
	for i, file := range allocation.Files {
		seal := retainedDiskSeal{Bytes: file.Artifact.Bytes, SHA256: file.Artifact.SHA256, Device: file.Object.Device, Inode: file.Object.Inode}
		if i == 0 {
			prepared.Disks.Root = seal
		} else {
			prepared.Disks.Data = seal
		}
	}
	_, result := coldRecoveryFixture()
	result.Command = c.Cold
	result.Status.OperationID = c.Cold.Identity.OperationID
	result.Status.CommandSHA256 = c.Cold.SHA256()
	result.Status.ProfileSHA256 = profileHash(p)
	result.Status.StartedAt = c.Cold.IssuedAt
	result.CompletedAt = c.Cold.IssuedAt
	result.CurrentCompatibility = c.Cold.Abort.Command.Resume.Manifest.Compatibility
	result.Runtime = checkpointRuntimeFixture(c.Cold.Identity.OperationID, c.Cold.SHA256(), result.CurrentCompatibility.HostBootID)
	if !result.ValidFor(c.Cold) {
		t.Fatal("completed winner fixture")
	}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	for n, v := range map[string]any{"prepared.json": prepared, "launch.json": prepared, "completed.json": result} {
		if e = writeExclusive(dir, n, v); e != nil {
			t.Fatal(e)
		}
	}
	persistent, e := checkpointDirectory(p.Workspace, "persistent")
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(persistent, c.Cold.Identity.OperationID+".started.json", result.Status); e != nil {
		t.Fatal(e)
	}
	before := probeTree(t, p.Workspace)
	if _, found, e := f.LookupCheckpointColdRecovery(context.Background(), c.Cold); e != nil || found {
		t.Fatal("unexpected pre-repair lookup", e)
	}
	if _, e = f.disposeCheckpointCold(context.Background(), c, disposalObserve(c)); e == nil {
		t.Fatal("completed runtime disposed")
	}
	after := probeTree(t, p.Workspace)
	if snapshotHash(before) != snapshotHash(after) {
		t.Fatal("winner repair modified target")
	}
	looked, found, e := f.LookupCheckpointColdRecovery(context.Background(), c.Cold)
	if e != nil || !found || snapshotHash(looked) != snapshotHash(result) {
		t.Fatal("winner not published", e)
	}
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints")
	if _, e = os.Lstat(filepath.Join(source, c.Cold.Identity.OperationID+".cold-disposal-intent.json")); !os.IsNotExist(e) {
		t.Fatal("winner was fenced", e)
	}
}
