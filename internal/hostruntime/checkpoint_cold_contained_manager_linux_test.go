//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func coldContainedFixture(t *testing.T, runtimeIdentity ...bool) (*PersistentFleet, CheckpointColdContainedRecoveryCommand, Profile, PersistentOwnership, PersistentContainment) {
	t.Helper()
	f, old, p, prepared, _ := coldLaunchedFixture(t, runtimeIdentity...)
	id := old.Cold.Identity.OperationID
	if e := os.Remove(filepath.Join(p.Workspace, "persistent-ownership", id+".launched.json")); e != nil {
		t.Fatal(e)
	}
	// Match the actual pinned Firecracker bytes, rather than a fake executable inode.
	jailed := filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root", "firecracker")
	if e := os.WriteFile(jailed, []byte("cold launch immutable binary fixture"), 0500); e != nil {
		t.Fatal(e)
	}
	hash, _ := prepared.SHA256()
	a := PersistentContainment{1, id, old.Cold.SHA256(), hash, prepared.BootID, prepared.Helper, prepared.Cgroup, "atomic-cgroupfd-v1", time.Now().UTC()}
	if e := writeExclusive(filepath.Join(p.Workspace, "persistent-ownership"), id+".containment.json", a); e != nil {
		t.Fatal(e)
	}
	c := CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Cold: old.Cold, IssuedAt: time.Now().UTC(), TerminationAcknowledged: true, TargetDataLossAcknowledged: true}
	if !c.Valid() || !a.ValidFor(prepared) {
		t.Fatal("invalid fixture")
	}
	return f, c, p, prepared, a
}
func noContainedResources(context.Context, Profile, PersistentOwnership, PersistentContainment) error {
	return nil
}
func recordedContainedDrain(ctx context.Context, p Profile, prepared PersistentOwnership, a PersistentContainment, sha string) (coldContainedDrainProof, error) {
	now := time.Now().UTC()
	dir := filepath.Join(p.Workspace, "checkpoint-cold-contained-recovery")
	var prior coldContainedKill
	if raw, e := readCheckpointCleanupFile(filepath.Join(dir, "kill-request.json")); e == nil {
		if e = decode(raw, &prior); e != nil {
			return coldContainedDrainProof{}, e
		}
		now = prior.RequestedAt
	}
	proof := coldContainedDrainProof{1, sha, prepared, a, now, now}
	kill := coldContainedKill{1, sha, a.SHA256(), now}
	for n, v := range map[string]any{"kill-request.json": kill, "kill-issued.json": kill, "empty.json": proof} {
		if e := writeColdRecoveryExact(dir, n, v); e != nil {
			return proof, e
		}
	}
	return proof, nil
}
func TestColdContainedRecoveryJournalAndPublicationReplay(t *testing.T) {
	f, c, p, _, _ := coldContainedFixture(t)
	r, e := f.recoverCheckpointColdContained(context.Background(), c, noContainedResources, recordedContainedDrain)
	if e != nil || !r.ValidFor(c) {
		t.Fatal("contained recovery", e)
	}
	if _, e = VerifyRecoveredCheckpointColdContainedHistory(context.Background(), p.Workspace); e != nil {
		t.Fatal("history", e)
	}
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-contained-recovered.json")
	if e = os.Remove(source); e != nil {
		t.Fatal(e)
	}
	again, e := f.recoverCheckpointColdContained(context.Background(), c, noContainedResources, recordedContainedDrain)
	if e != nil || snapshotHash(again) != snapshotHash(r) {
		t.Fatal("publication replay", e)
	}
	if _, e = f.ColdRecoverCheckpoint(context.Background(), c.Cold); e == nil {
		t.Fatal("old cold command relaunched")
	}
	for _, name := range []string{filepath.Join("persistent-ownership", c.Cold.Identity.OperationID+".launched.json"), filepath.Join("persistent", c.Cold.Identity.OperationID+".stopped.json")} {
		if _, e = os.Lstat(filepath.Join(p.Workspace, name)); !os.IsNotExist(e) {
			t.Fatal("invented receipt", name, e)
		}
	}
}
func TestColdContainedRecoveryRefusesUnprovenAuthorityBeforeFence(t *testing.T) {
	for _, kind := range []string{"legacy", "wrong-cgroup", "wrong-policy", "launched", "live-helper", "old-boot", "cancel-after-validation"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p, prepared, a := coldContainedFixture(t)
			att := filepath.Join(p.Workspace, "persistent-ownership", prepared.OperationID+".containment.json")
			validate := noContainedResources
			switch kind {
			case "legacy":
				os.Remove(att)
			case "wrong-cgroup":
				a.Cgroup.Inode++
				os.Remove(att)
				writeExclusive(filepath.Dir(att), filepath.Base(att), a)
			case "wrong-policy":
				a.Policy = "attach-after-start"
				os.Remove(att)
				writeExclusive(filepath.Dir(att), filepath.Base(att), a)
			case "launched":
				writeExclusive(filepath.Dir(att), prepared.OperationID+".launched.json", struct{}{})
			case "live-helper":
				validate = func(context.Context, Profile, PersistentOwnership, PersistentContainment) error {
					p := prepared
					p.Helper, _ = ownershipProcess(os.Getpid())
					return verifyContainedHelperDead(p)
				}
			case "old-boot":
				validate = func(context.Context, Profile, PersistentOwnership, PersistentContainment) error {
					p := prepared
					p.BootID = "11234567-89ab-cdef-0123-456789abcdef"
					return verifyContainedHelperDead(p)
				}
			}
			ctx := context.Background()
			if kind == "cancel-after-validation" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				validate = func(context.Context, Profile, PersistentOwnership, PersistentContainment) error { cancel(); return nil }
			}
			calls := 0
			drain := func(context.Context, Profile, PersistentOwnership, PersistentContainment, string) (coldContainedDrainProof, error) {
				calls++
				return coldContainedDrainProof{}, errors.New("unexpected")
			}
			if _, e := f.recoverCheckpointColdContained(ctx, c, validate, drain); e == nil || calls != 0 {
				t.Fatal("unsafe mutation", e, calls)
			}
			source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-contained-recovery-intent.json")
			if _, e := os.Lstat(source); !os.IsNotExist(e) {
				t.Fatal("invalid proof fenced source", e)
			}
		})
	}
}
func TestColdContainedRecoveryInterruptedDrainRetainsExactFence(t *testing.T) {
	f, c, p, _, _ := coldContainedFixture(t)
	stop := errors.New("after kill before drained publication")
	drain := func(ctx context.Context, p Profile, pr PersistentOwnership, a PersistentContainment, h string) (coldContainedDrainProof, error) {
		proof, e := recordedContainedDrain(ctx, p, pr, a, h)
		if e != nil {
			return proof, e
		}
		return proof, stop
	}
	if _, e := f.recoverCheckpointColdContained(context.Background(), c, noContainedResources, drain); !errors.Is(e, stop) {
		t.Fatal(e)
	}
	if _, e := f.ColdRecoverCheckpoint(context.Background(), c.Cold); e == nil {
		t.Fatal("partial fence released")
	}
	replayDrain := func(ctx context.Context, p Profile, pr PersistentOwnership, a PersistentContainment, h string) (coldContainedDrainProof, error) {
		var proof coldContainedDrainProof
		raw, e := readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-contained-recovery", "empty.json"))
		if e == nil {
			e = decode(raw, &proof)
		}
		return proof, e
	}
	r, e := f.recoverCheckpointColdContained(context.Background(), c, func(context.Context, Profile, PersistentOwnership, PersistentContainment) error {
		t.Fatal("initial live validation repeated after empty proof")
		return nil
	}, replayDrain)
	if e != nil || !r.ValidFor(c) {
		t.Fatal(e)
	}
	if _, e = VerifyRecoveredCheckpointColdContainedHistory(context.Background(), p.Workspace); e != nil {
		t.Fatal(e)
	}
}

func TestColdContainedRecoveryKillJournalPrefixes(t *testing.T) {
	for _, boundary := range []string{"kill-request.json", "kill-issued.json"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, p, _, _ := coldContainedFixture(t)
			stop := errors.New("journal boundary")
			first := func(ctx context.Context, p Profile, pr PersistentOwnership, a PersistentContainment, h string) (coldContainedDrainProof, error) {
				k := coldContainedKill{1, h, a.SHA256(), time.Now().UTC()}
				dir := filepath.Join(p.Workspace, "checkpoint-cold-contained-recovery")
				for _, name := range []string{"kill-request.json", "kill-issued.json"} {
					if e := writeColdRecoveryExact(dir, name, k); e != nil {
						return coldContainedDrainProof{}, e
					}
					if name == boundary {
						return coldContainedDrainProof{}, stop
					}
				}
				return coldContainedDrainProof{}, stop
			}
			if _, e := f.recoverCheckpointColdContained(context.Background(), c, noContainedResources, first); !errors.Is(e, stop) {
				t.Fatal(e)
			}
			if _, found, e := f.LookupCheckpointColdContainedRecovery(context.Background(), c); e != nil || found {
				t.Fatal("premature completion", e)
			}
			r, e := f.recoverCheckpointColdContained(context.Background(), c, noContainedResources, recordedContainedDrain)
			if e != nil || !r.ValidFor(c) {
				t.Fatal(e)
			}
			if _, e = VerifyRecoveredCheckpointColdContainedHistory(context.Background(), p.Workspace); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestColdContainedRemovalReplaysMissingExecutable(t *testing.T) {
	_, c, p, prepared, _ := coldContainedFixture(t)
	id := prepared.OperationID
	fd, e := openOwnershipPath(filepath.Join(p.Workspace, "persistent-disks", id), unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	var entries []coldLaunchRemovalEntry
	if e = coldLaunchInventory(fd, "", id, &entries); e != nil {
		t.Fatal(e)
	}
	if e = hashContainedExecutable(fd, id, entries, true); e != nil {
		t.Fatal(e)
	}
	hash, _ := prepared.SHA256()
	plan := coldLaunchRemovalPlan{1, c.SHA256(), hash, entries}
	dir, _ := checkpointDirectory(p.Workspace, "checkpoint-cold-contained-recovery")
	if e = writeExclusive(dir, "plan.json", plan); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root", "firecracker")); e != nil {
		t.Fatal(e)
	}
	if e = removeColdContainedFiles(context.Background(), p, c, prepared); e != nil {
		t.Fatal("partial executable unlink replay", e)
	}
	if _, e = os.Stat(filepath.Join(p.Workspace, "persistent-disks", id)); !os.IsNotExist(e) {
		t.Fatal("owned payload retained", e)
	}
}

func TestColdContainedExecutableMetadataAndContent(t *testing.T) {
	for _, kind := range []string{"runtime-owner", "runtime-owner-0555", "foreign-group", "writable", "changed-content"} {
		t.Run(kind, func(t *testing.T) {
			_, c, p, prepared, _ := coldContainedFixture(t)
			path := filepath.Join(p.Workspace, "persistent-disks", prepared.OperationID, "jails", "firecracker", prepared.OperationID, "root", "firecracker")
			switch kind {
			case "runtime-owner", "runtime-owner-0555":
				if e := os.Chown(path, int(prepared.RuntimeUID), int(prepared.RuntimeGID)); e != nil {
					t.Fatal(e)
				}
				if kind == "runtime-owner-0555" {
					if e := os.Chmod(path, 0555); e != nil {
						t.Fatal(e)
					}
				}
			case "foreign-group":
				if e := os.Chown(path, 0, int(prepared.RuntimeGID)+1); e != nil {
					t.Fatal(e)
				}
			case "writable":
				if e := os.Chmod(path, 0700); e != nil {
					t.Fatal(e)
				}
			case "changed-content":
				if e := os.WriteFile(path, []byte("changed binary"), 0500); e != nil {
					t.Fatal(e)
				}
			}
			e := inspectColdContainedFiles(p, c, prepared)
			if (e == nil) != (kind == "runtime-owner" || kind == "runtime-owner-0555") {
				t.Fatal("executable admission", kind, e)
			}
		})
	}
}
