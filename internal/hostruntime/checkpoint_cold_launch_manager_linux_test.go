//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func coldLaunchedFixture(t *testing.T, runtimeIdentity ...bool) (*PersistentFleet, CheckpointColdLaunchRecoveryCommand, Profile, PersistentOwnership, LaunchedOwnership) {
	t.Helper()
	f, d, p := coldAllocatedFixture(t, runtimeIdentity...)
	c := CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("6", 32), Cold: d.Cold, IssuedAt: time.Now().UTC(), TargetDataLossAcknowledged: true}
	allocation, e := readColdAllocationMetadata(p.Workspace, c.Cold, profileHash(p))
	if e != nil {
		t.Fatal(e)
	}
	seals := checkpointColdDisks{}
	for i, a := range allocation.Files {
		seal := retainedDiskSeal{Device: a.Object.Device, Inode: a.Object.Inode, Bytes: a.Artifact.Bytes, SHA256: a.Artifact.SHA256}
		if i == 0 {
			seals.Root = seal
		} else {
			seals.Data = seal
		}
	}
	for _, name := range []string{"firecracker", "jailer"} {
		path := filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, name)
		if e = os.WriteFile(path, []byte("cold launch immutable binary fixture"), 0555); e != nil {
			t.Fatal(e)
		}
		if e = os.Chown(path, 0, 0); e != nil {
			t.Fatal(e)
		}
		if e = os.Chmod(path, 0555); e != nil {
			t.Fatal(e)
		}
	}
	coldPrepared := checkpointColdPrepared{1, c.Cold.SHA256(), profileHash(p), seals}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	for _, name := range []string{"prepared.json", "launch.json"} {
		if e = writeExclusive(dir, name, coldPrepared); e != nil {
			t.Fatal(e)
		}
	}
	id := c.Cold.Identity.OperationID
	intent := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: id, CommandSHA256: c.Cold.SHA256(), ProfileSHA256: profileHash(p), RuntimeProfile: p.RuntimeProfile, RuntimeProfileSHA256: p.RuntimeProfileSHA256, NetworkMode: "isolated_no_nic", State: "starting", StartedAt: c.IssuedAt}
	if _, e = checkpointDirectory(p.Workspace, "persistent"); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(filepath.Join(p.Workspace, "persistent"), id+".intent.json", intent); e != nil {
		t.Fatal(e)
	}
	prepared := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: c.Cold.SHA256(), ProfileSHA256: profileHash(p), RuntimeProfileSHA256: p.RuntimeProfileSHA256, NetworkMode: "isolated_no_nic", RuntimeUID: p.UID, RuntimeGID: p.GID, BootID: c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: ProcessIdentity{PID: 2000000000, StartTicks: 1}, Work: allocation.Allocation.Directories[1], Jail: allocation.Allocation.Directories[5], RootDisk: allocation.Files[0].Object, DataDisk: allocation.Files[1].Object, Cgroup: ObjectIdentity{1, 2}, Namespace: ObjectIdentity{1, 3}, RootSize: seals.Root.Bytes, DataSize: seals.Data.Bytes, PreparedAtUTC: c.IssuedAt}
	hash, e := prepared.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	executablePath := filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root", "firecracker")
	if e = os.WriteFile(executablePath, []byte("pinned fixture executable"), 0500); e != nil {
		t.Fatal(e)
	}
	executableFD, e := openOwnershipPath(executablePath, unix.O_RDONLY)
	if e != nil {
		t.Fatal(e)
	}
	executable, _, e := ownershipObjectFD(executableFD)
	unix.Close(executableFD)
	if e != nil {
		t.Fatal(e)
	}
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: id, Process: ProcessIdentity{PID: 2000000001, StartTicks: 2}, Executable: executable, LaunchedAt: c.IssuedAt}
	lock, e := persistentLock(p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	if e = writePersistentPrepared(p.Workspace, prepared); e != nil {
		t.Fatal(e)
	}
	if e = writePersistentLaunched(p.Workspace, prepared, launched); e != nil {
		t.Fatal(e)
	}
	lock.Close()
	if !c.Valid() {
		t.Fatal("command fixture")
	}
	return f, c, p, prepared, launched
}
func noColdLaunchResources(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
	return nil
}
func TestCheckpointColdLaunchRecoveryCollectsAndRepairsPublication(t *testing.T) {
	f, c, p, _, _ := coldLaunchedFixture(t)
	result, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources)
	if e != nil || !result.ValidFor(c) {
		t.Fatal("recovery", e)
	}
	if _, e = VerifyRecoveredCheckpointColdLaunchHistory(context.Background(), p.Workspace); e != nil {
		t.Fatal("history", e)
	}
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-launch-recovered.json")
	if e = os.Remove(source); e != nil {
		t.Fatal(e)
	}
	again, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources)
	if e != nil || snapshotHash(again) != snapshotHash(result) {
		t.Fatal("lost publication", e)
	}
	if _, e = f.ColdRecoverCheckpoint(context.Background(), c.Cold); e == nil {
		t.Fatal("fenced command relaunched")
	}
	if _, e = os.Lstat(filepath.Join(p.Workspace, "persistent", c.Cold.Identity.OperationID+".stopped.json")); !os.IsNotExist(e) {
		t.Fatal("fabricated stopped receipt")
	}
}
func TestCheckpointColdLaunchRecoveryDrainFailureRetainsFence(t *testing.T) {
	f, c, p, _, _ := coldLaunchedFixture(t)
	fail := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		return errors.New("drain boundary")
	}
	if _, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, fail); e == nil {
		t.Fatal("failure lost")
	}
	if _, e := os.Lstat(filepath.Join(p.Workspace, "checkpoint-cold-launch-recovery", "intent.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := f.ColdRecoverCheckpoint(context.Background(), c.Cold); e == nil {
		t.Fatal("partial fence bypass")
	}
	if _, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources); e != nil {
		t.Fatal("drain replay", e)
	}
}
func TestCheckpointColdLaunchRecoveryRejectsMissingOrChangedEvidence(t *testing.T) {
	for _, kind := range []string{"missing launched", "live helper", "old boot", "changed file", "unknown file", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p, prepared, launched := coldLaunchedFixture(t)
			switch kind {
			case "missing launched":
				os.Remove(filepath.Join(p.Workspace, "persistent-ownership", c.Cold.Identity.OperationID+".launched.json"))
			case "changed file":
				os.Rename(filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, "jails", "firecracker", c.Cold.Identity.OperationID, "root", "data.ext4"), filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, "foreign"))
			case "unknown file":
				os.WriteFile(filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, "foreign"), []byte("retain"), 0600)
			}
			validate := noColdLaunchResources
			if kind == "live helper" || kind == "old boot" {
				validate = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
					if kind == "live helper" {
						prepared.Helper, _ = ownershipProcess(os.Getpid())
					} else {
						prepared.BootID = "11234567-89ab-cdef-0123-456789abcdef"
					}
					return verifyColdLaunchDead(prepared, launched)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "canceled" {
				validate = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
			}
			if _, e := f.recoverCheckpointColdLaunch(ctx, c, validate, noColdLaunchResources); e == nil {
				t.Fatal("unsafe recovery")
			}
			if _, e := os.Lstat(filepath.Join(p.Workspace, "checkpoint-cold-launch-recovery", "receipt.json")); !os.IsNotExist(e) {
				t.Fatal("released unsafe target")
			}
		})
	}
}

func coldLaunchedStarted(t *testing.T, p Profile, c CheckpointColdLaunchRecoveryCommand) PersistentStatus {
	t.Helper()
	_, result := coldRecoveryFixture()
	s := result.Status
	s.OperationID = c.Cold.Identity.OperationID
	s.CommandSHA256 = c.Cold.SHA256()
	s.ProfileSHA256 = profileHash(p)
	s.RuntimeProfile = p.RuntimeProfile
	s.RuntimeProfileSHA256 = p.RuntimeProfileSHA256
	s.StartedAt = c.IssuedAt
	s.Evidence.RuntimeUID = p.UID
	s.Evidence.CgroupLimits = runtimeCgroupLimits(p.RuntimeShape())
	if !s.ValidObservation() {
		t.Fatal("started fixture")
	}
	return s
}
func TestCheckpointColdLaunchRecoveryStartedGapBindings(t *testing.T) {
	for _, kind := range []string{"valid", "boot", "command", "profile", "evidence"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p, _, _ := coldLaunchedFixture(t)
			s := coldLaunchedStarted(t, p, c)
			switch kind {
			case "boot":
				s.GuestBootID = c.Cold.Abort.Command.Resume.Manifest.Source.GuestBootID
				s.Evidence.GuestBootID = s.GuestBootID
			case "command":
				s.CommandSHA256 = strings.Repeat("1", 64)
			case "profile":
				s.ProfileSHA256 = strings.Repeat("1", 64)
			case "evidence":
				s.Evidence.SeccompMode = 0
			}
			if e := writeExclusive(filepath.Join(p.Workspace, "persistent"), c.Cold.Identity.OperationID+".started.json", s); e != nil {
				t.Fatal(e)
			}
			_, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources)
			if (e == nil) != (kind == "valid") {
				t.Fatal(kind, e)
			}
		})
	}
}
func TestCheckpointColdLaunchRecoveryLiveCompletedWinnerRepairsSource(t *testing.T) {
	f, c, p, _, _ := coldLaunchedFixture(t)
	s := coldLaunchedStarted(t, p, c)
	_, result := coldRecoveryFixture()
	result.Command = c.Cold
	result.Status = s
	result.CompletedAt = time.Now().UTC()
	result.CurrentCompatibility = c.Cold.Abort.Command.Resume.Manifest.Compatibility
	result.Runtime = checkpointRuntimeFixture(c.Cold.Identity.OperationID, c.Cold.SHA256(), result.CurrentCompatibility.HostBootID)
	if !result.ValidFor(c.Cold) {
		t.Fatal("winner fixture")
	}
	if e := writeExclusive(filepath.Join(p.Workspace, "persistent"), c.Cold.Identity.OperationID+".started.json", s); e != nil {
		t.Fatal(e)
	}
	if e := writeExclusive(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), "completed.json", result); e != nil {
		t.Fatal(e)
	}
	fake := &fakePersistent{}
	f.managers[c.Cold.Identity.OperationID].session = fake
	before := probeTree(t, p.Workspace)
	if _, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources); e == nil {
		t.Fatal("disposed completed winner")
	}
	if fake.stops != 0 || snapshotHash(before) != snapshotHash(probeTree(t, p.Workspace)) {
		t.Fatal("winner touched")
	}
	got, found, e := f.LookupCheckpointColdRecovery(context.Background(), c.Cold)
	if e != nil || !found || snapshotHash(got) != snapshotHash(result) {
		t.Fatal("winner publication", e)
	}
}

func TestCheckpointColdLaunchRecoveryRemovalPrefixes(t *testing.T) {
	for _, cut := range []string{"file", "directory", "substituted parent"} {
		t.Run(cut, func(t *testing.T) {
			f, c, p, prepared, launched := coldLaunchedFixture(t)
			source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints")
			if e := writeColdRecoveryExact(source, c.Cold.Identity.OperationID+".cold-launch-recovery-intent.json", c); e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(p.Workspace, "checkpoint-cold-launch-recovery")
			if e := writeColdRecoveryExact(dir, "intent.json", c); e != nil {
				t.Fatal(e)
			}
			if e := writeColdRecoveryExact(dir, "drained.json", coldLaunchDrained{1, c.SHA256(), prepared, launched, time.Now().UTC()}); e != nil {
				t.Fatal(e)
			}
			work := filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID)
			fd, e := openOwnershipPath(work, unix.O_RDONLY|unix.O_DIRECTORY)
			if e != nil {
				t.Fatal(e)
			}
			var entries []coldLaunchRemovalEntry
			e = coldLaunchInventory(fd, "", c.Cold.Identity.OperationID, &entries)
			unix.Close(fd)
			if e != nil {
				t.Fatal(e)
			}
			hash, _ := prepared.SHA256()
			if e = writeColdRecoveryExact(dir, "plan.json", coldLaunchRemovalPlan{1, c.SHA256(), hash, entries}); e != nil {
				t.Fatal(e)
			}
			root := filepath.Join(work, "jails", "firecracker", c.Cold.Identity.OperationID, "root")
			if e = os.Remove(filepath.Join(root, "root.ext4")); e != nil {
				t.Fatal(e)
			}
			if cut != "file" {
				if e = os.Remove(filepath.Join(root, "data.ext4")); e != nil {
					t.Fatal(e)
				}
				if e = os.Remove(filepath.Join(root, "firecracker")); e != nil {
					t.Fatal(e)
				}
				if e = os.Remove(root); e != nil {
					t.Fatal(e)
				}
			}
			if cut == "substituted parent" {
				parent := filepath.Dir(root)
				retained, err := os.MkdirTemp(filepath.Dir(f.dir), ".cold-parent-retained-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(retained) })
				if e = os.Rename(parent, filepath.Join(retained, "original")); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(parent, 0700); e != nil {
					t.Fatal(e)
				}
			}
			before := probeTree(t, p.Workspace)
			_, e = f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources)
			if cut == "substituted parent" {
				if e == nil || snapshotHash(before) != snapshotHash(probeTree(t, p.Workspace)) {
					t.Fatal("substitution accepted or changed", e)
				}
			} else if e != nil {
				t.Fatal("prefix replay", e)
			}
		})
	}
}
func TestCheckpointColdLaunchRecoveryMutatedTargetPreservesSource(t *testing.T) {
	f, c, p, _, _ := coldLaunchedFixture(t)
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "checkpoint-artifacts", c.Cold.Abort.Command.Resume.Manifest.CheckpointID, "root.ext4")
	digest := func(path string) string {
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		h := sha256.New()
		if _, e = io.Copy(h, f); e != nil {
			t.Fatal(e)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	before := digest(source)
	target := filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID, "jails", "firecracker", c.Cold.Identity.OperationID, "root", "root.ext4")
	file, e := os.OpenFile(target, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	_, e = file.WriteAt([]byte("guest mutated target"), 8192)
	file.Close()
	if e != nil {
		t.Fatal(e)
	}
	if digest(target) == before {
		t.Fatal("mutation absent")
	}
	if _, e = f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources); e != nil {
		t.Fatal(e)
	}
	if digest(source) != before {
		t.Fatal("source changed")
	}
}

func TestCheckpointColdLaunchRecoveryRootArtifactsWithServiceGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root service group fixture requires root")
	}
	if os.Getenv("SHAPEBOX_COLD_GROUP_CHILD") != "1" {
		exe, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(exe, "-test.run=^TestCheckpointColdLaunchRecoveryRootArtifactsWithServiceGroup$", "-test.v")
		cmd.Env = append(os.Environ(), "SHAPEBOX_COLD_GROUP_CHILD=1")
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("service group subprocess: %v: %s", e, out)
		}
		return
	}
	if e := syscall.Setgid(61002); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"valid", "content", "gid", "writable", "owner", "otherpath"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p, _, _ := coldLaunchedFixture(t)
			work := filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID)
			artifact := filepath.Join(work, "firecracker")
			switch kind {
			case "content":
				if e := os.WriteFile(artifact, []byte("changed immutable bytes"), 0555); e != nil {
					t.Fatal(e)
				}
			case "gid":
				if e := os.Chown(artifact, 0, 65000); e != nil {
					t.Fatal(e)
				}
			case "writable":
				if e := os.Chmod(artifact, 0755); e != nil {
					t.Fatal(e)
				}
			case "owner":
				if e := os.Chown(artifact, int(p.UID), 0); e != nil {
					t.Fatal(e)
				}
			case "otherpath":
				if e := os.Chown(filepath.Join(work, "jails"), 0, 0); e != nil {
					t.Fatal(e)
				}
			}
			before := probeTree(t, p.Workspace)
			_, e := f.recoverCheckpointColdLaunch(context.Background(), c, noColdLaunchResources, noColdLaunchResources)
			if kind == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				if e = syscall.Setgid(0); e != nil {
					t.Fatal(e)
				}
				defer syscall.Setgid(61002)
				if _, e = VerifyRecoveredCheckpointColdLaunchHistory(context.Background(), p.Workspace); e != nil {
					t.Fatal("root CLI group verifier", e)
				}
				dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
				for _, name := range []string{"root.ext4.create.json", "root.ext4.created.json", "data.ext4.create.json", "data.ext4.created.json"} {
					path := filepath.Join(dir, name)
					raw, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					var record checkpointColdFileAllocation
					if json.Unmarshal(raw, &record) != nil {
						t.Fatal("allocation fixture")
					}
					record.GID = 65000
					raw, err = json.Marshal(record)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if _, e = VerifyRecoveredCheckpointColdLaunchHistory(context.Background(), p.Workspace); e == nil {
					t.Fatal("changed creator group accepted")
				}
			} else {
				if e == nil || snapshotHash(before) != snapshotHash(probeTree(t, p.Workspace)) {
					t.Fatal("unsafe artifact accepted or changed", e)
				}
			}
		})
	}
}
