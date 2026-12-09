//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type collectUntouchedBackend struct{ t *testing.T }

func (b *collectUntouchedBackend) Inspect(context.Context) (Evidence, error) {
	b.t.Fatal("historical collection inspected current runtime")
	return Evidence{}, ErrRecoveryRequired
}
func (b *collectUntouchedBackend) Stop() error {
	b.t.Fatal("historical collection stopped current runtime")
	return ErrRecoveryRequired
}

// Synthetic receipts bind real protected files and inode plans. No VM is
// started, and the live-session slot below is only an untouched-object probe.
func checkpointCollectArtifactsFixture(t *testing.T, fleetIdentity ...bool) (*PersistentManager, CheckpointCollectCommand, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected artifact collection requires Linux root")
	}
	var p Profile
	var target SuspendResult
	var rc ResumeCommand
	if len(fleetIdentity) > 0 && fleetIdentity[0] {
		p, target, rc, _ = checkpointProjectionFixture(t, filepath.Join(t.TempDir(), "owner"), "fleet-runtime-identity")
	} else {
		p, target, rc, _ = checkpointProjectionFixture(t)
	}
	sparse := func(path string, size int64, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Truncate(size); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err = f.Sync(); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	zeroHash := func(size int64) string {
		t.Helper()
		f, err := os.Open("/dev/zero")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h := sha256.New()
		if n, err := io.CopyN(h, f, size); err != nil || n != size {
			t.Fatal("zero digest", n, err)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	small := checkpoint.Artifact{Bytes: 4096, SHA256: zeroHash(4096)}
	memory := checkpoint.Artifact{Bytes: target.Manifest.Resources.MemoryMiB << 20, SHA256: zeroHash(target.Manifest.Resources.MemoryMiB << 20)}
	target.Manifest.Artifacts = checkpoint.Artifacts{Root: small, Data: small, Memory: memory, State: small}
	rc.Manifest = target.Manifest
	rc.ManifestSHA256 = target.Manifest.SHA256()
	c, _ := checkpointCollectFixture()
	c.Target = target
	c.Resume.Command = rc
	c.Resume.Status.OperationID = rc.Identity.OperationID
	c.Resume.Status.CommandSHA256 = rc.SHA256()
	c.Resume.Status.ProfileSHA256 = rc.ProfileSHA256
	c.Resume.Status.RuntimeProfile = &rc.Manifest.Resources
	c.Resume.Status.RuntimeProfileSHA256 = rc.Manifest.Resources.SHA256()
	c.Resume.Runtime = checkpointRuntimeFixture(rc.Identity.OperationID, rc.SHA256(), rc.CurrentCompatibility.HostBootID)
	next := target.Command
	next.CheckpointID = c.Successor.Command.CheckpointID
	next.Source.StartOperationID = rc.Identity.OperationID
	next.Source.StartCommandSHA256 = rc.SHA256()
	next.Source.Generation = rc.Identity.MachineGeneration
	next.Source.AssignmentID = rc.Identity.AssignmentID
	next.Source.AssignmentEpoch = rc.Identity.AssignmentEpoch
	next.Source.SuspendOperationID = c.Successor.Command.Source.SuspendOperationID
	next.IssuedAt = c.Successor.Command.IssuedAt
	c.Successor.Command = next
	c.Successor.Manifest = target.Manifest
	c.Successor.Manifest.CheckpointID = next.CheckpointID
	c.Successor.Manifest.Source = next.ManifestSource()
	c.Successor.Manifest.CreatedAt = c.Successor.CompletedAt.Add(-2e9)
	c.Successor.SourceExit.Runtime = c.Resume.Runtime
	c.ProfileSHA256 = profileHash(p)
	c.NodeGenerationSHA256 = target.Manifest.Source.NodeGenerationSHA256
	c.DiskOwnerOperationID = target.Manifest.Source.DiskOwnerOperationID
	c.MachineID = target.Manifest.Source.MachineID
	c.NodeID = target.Manifest.Source.NodeID
	if !c.Valid() {
		t.Fatalf("invalid file fixture target=%v resume=%v successor=%v", c.Target.ValidFor(c.Target.Command), c.Resume.ValidFor(c.Resume.Command), c.Successor.ValidFor(c.Successor.Command))
	}
	writeJSON := func(path string, value any, canonical bool) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if !canonical {
			raw = append(raw, '\n')
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	journals := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, value := range map[string]any{target.Command.Source.SuspendOperationID + ".suspended.json": target, rc.Identity.OperationID + ".resume-intent.json": rc, rc.Identity.OperationID + ".resumed.json": c.Resume, rc.Identity.OperationID + ".resume-exited.json": c.Successor.SourceExit, next.Source.SuspendOperationID + ".suspend-intent.json": next, next.Source.SuspendOperationID + ".suspended.json": c.Successor} {
		writeJSON(filepath.Join(journals, name), value, false)
	}
	for _, s := range []SuspendResult{target, c.Successor} {
		storeDir := filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID)
		if err := os.MkdirAll(storeDir, 0700); err != nil {
			t.Fatal(err)
		}
		writeJSON(filepath.Join(storeDir, "manifest.json"), s.Manifest.Canonical(), true)
		captures := filepath.Join(p.Workspace, "checkpoint-captures", s.Manifest.CheckpointID)
		for name, a := range map[string]checkpoint.Artifact{checkpoint.RootFileName: small, checkpoint.DataFileName: small, checkpoint.MemoryFileName: memory, checkpoint.StateFileName: small} {
			sparse(filepath.Join(storeDir, name), a.Bytes, 0600)
			sparse(filepath.Join(captures, name), a.Bytes, 0600)
		}
		writeFixturePublicationProvenance(t, filepath.Join(p.Workspace, "checkpoint-artifacts"), s.Manifest)
		owner := checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &s.SourceExit}
		if s.Manifest.CheckpointID == target.Manifest.CheckpointID {
			identity := rc.ResumeIdentity()
			owner.Resume = &identity
			owner.Runtime = &c.Resume.Runtime
			owner.ResumeExit = &c.Successor.SourceExit
			owner.Phase = "resume_exited"
			owner.Revision = 4
		}
		writeJSON(filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID+".ownership.json"), owner, false)
	}
	id := rc.Identity.OperationID
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	for name, a := range map[string]checkpoint.Artifact{"checkpoint-memory.bin": memory, "checkpoint-state.bin": small} {
		sparse(filepath.Join(jail, name), a.Bytes, 0444)
	}
	for _, name := range []string{"root.ext4", "data.ext4"} {
		path := filepath.Join(jail, name)
		sparse(path, small.Bytes, 0600)
		if err := os.Chown(path, 61001, 61001); err != nil {
			t.Fatal(err)
		}
	}
	object := func(path string) ObjectIdentity {
		t.Helper()
		fd, err := openOwnershipPath(path, unix.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		o, _, err := ownershipObjectFD(fd)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	prepared := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: rc.SHA256(), ProfileSHA256: profileHash(p), RuntimeProfileSHA256: target.Manifest.Resources.SHA256(), NetworkMode: "isolated_no_nic", RuntimeUID: 61001, RuntimeGID: 61001, BootID: rc.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{PID: 2000000000, StartTicks: 1}, Work: object(work), Jail: object(jail), RootDisk: object(filepath.Join(jail, "root.ext4")), DataDisk: object(filepath.Join(jail, "data.ext4")), Cgroup: ObjectIdentity{Device: 1, Inode: 2}, Namespace: ObjectIdentity{Device: 1, Inode: 3}, RootSize: small.Bytes, DataSize: small.Bytes, PreparedAtUTC: rc.IssuedAt}
	if err := writePersistentPrepared(p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	// A separate newer runtime directory is an artifact sentinel only. It is
	// deliberately not supplied as collection authority or a completed receipt.
	sentinel := filepath.Join(p.Workspace, "persistent-disks", strings.Repeat("8", 32), "live-successor-sentinel")
	if err := os.MkdirAll(filepath.Dir(sentinel), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinel, []byte("newer runtime must survive historical collection"), 0600); err != nil {
		t.Fatal(err)
	}
	m := &PersistentManager{ctx: context.Background(), p: p, session: &collectUntouchedBackend{t: t}, active: PersistentStatus{State: "running", OperationID: strings.Repeat("8", 32)}}
	t.Cleanup(func() {
		if m.lock != nil {
			m.lock.Close()
		}
	})
	return m, c, sentinel
}

func TestCheckpointCollectArtifactsPartialRemovalReplayAndCharges(t *testing.T) {
	for _, boundary := range []string{"none", "after-store", "after-capture", "after-backing"} {
		t.Run(boundary, func(t *testing.T) {
			m, c, sentinel := checkpointCollectArtifactsFixture(t)
			ctx := context.Background()
			session, active := m.session, m.active
			before, err := readCheckpointProjection(ctx, m.p)
			if err != nil {
				t.Fatal(err)
			}
			wantCharge := 5 * (c.Target.Manifest.Resources.MemoryMiB + c.Target.Manifest.Resources.DiskMiB + 64)
			if before.diskMiB != wantCharge {
				t.Fatalf("initial charge=%d want%d", before.diskMiB, wantCharge)
			}
			capture := filepath.Join(m.p.Workspace, "checkpoint-captures", c.Target.Manifest.CheckpointID)
			runtimeDir := filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Command.Identity.OperationID)
			jail := filepath.Join(runtimeDir, "jails", "firecracker", c.Resume.Command.Identity.OperationID, "root")
			var injected string
			switch boundary {
			case "after-store":
				injected = filepath.Join(capture, "foreign-fault")
			case "after-capture":
				injected = filepath.Join(jail, "checkpoint-memory.bin")
				if err = os.Chmod(injected, 0600); err != nil {
					t.Fatal(err)
				}
			case "after-backing":
				injected = filepath.Join(runtimeDir, "foreign-fault")
			}
			if boundary == "after-store" || boundary == "after-backing" {
				if err = os.WriteFile(injected, []byte("retain until explicit fixture repair"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if boundary != "none" {
				if _, err = m.CollectCheckpoint(ctx, c); err == nil {
					t.Fatal("injected failure accepted")
				}
				held, err := readCheckpointProjection(ctx, m.p)
				if err != nil || held.diskMiB != before.diskMiB {
					t.Fatal("partial removal released charge", held.diskMiB, err)
				}
				if _, done, err := m.LookupCheckpointCollect(ctx, c); err != nil || done {
					t.Fatal("premature collection receipt", done, err)
				}
				if _, err = os.Lstat(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Target.Manifest.CheckpointID)); !os.IsNotExist(err) {
					t.Fatal("store stage did not remove actual payloads", err)
				}
				if boundary == "after-capture" {
					err = os.Chmod(injected, 0444)
				} else {
					err = os.Remove(injected)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			result, err := m.CollectCheckpoint(ctx, c)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("collect/replay", err)
			}
			after, err := readCheckpointProjection(ctx, m.p)
			wantRemaining := 2 * (c.Target.Manifest.Resources.MemoryMiB + c.Target.Manifest.Resources.DiskMiB + 64)
			if err != nil || after.diskMiB != wantRemaining {
				t.Fatal("completed historical charge", after.diskMiB, wantRemaining, err)
			}
			for _, path := range []string{capture, runtimeDir, filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Target.Manifest.CheckpointID)} {
				if _, err = os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("historical payload remains", path, err)
				}
			}
			if m.session != session || snapshotHash(m.active) != snapshotHash(active) {
				t.Fatal("collection changed live successor slot")
			}
			data, err := os.ReadFile(sentinel)
			if err != nil || string(data) != "newer runtime must survive historical collection" {
				t.Fatal("successor runtime touched", err)
			}
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.Verify(ctx, c.Successor.Manifest.CheckpointID, c.Successor.Manifest.SHA256()); err != nil {
				store.Close()
				t.Fatal("successor checkpoint damaged", err)
			}
			store.Close()
			again, err := m.CollectCheckpoint(ctx, c)
			if err != nil || snapshotHash(again) != snapshotHash(result) {
				t.Fatal("completed cleanup replay changed receipt", err)
			}
			got, found, err := m.LookupCheckpointCollect(ctx, c)
			if err != nil || !found || snapshotHash(got) != snapshotHash(result) {
				t.Fatal("lookup replay", found, err)
			}
		})
	}
}

// Exercise final logical-machine cleanup and the same terminal history verifier
// used by network drain after a historical collection has already completed.
func TestCheckpointCollectFinalCleanupDrainRequiresCompletedCollectionPairs(t *testing.T) {
	m, c, sentinel := checkpointCollectArtifactsFixture(t)
	ctx := context.Background()
	if _, err := m.CollectCheckpoint(ctx, c); err != nil {
		t.Fatal(err)
	}
	// End only the synthetic live-slot probe; no real process is represented.
	m.session = nil
	m.active = PersistentStatus{State: "suspended"}
	if err := os.RemoveAll(filepath.Dir(sentinel)); err != nil {
		t.Fatal(err)
	}
	old, err := readPersistentPrepared(m.p.Workspace, c.Resume.Command.Identity.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	old.OperationID = c.DiskOwnerOperationID
	old.CommandSHA256 = c.Target.Manifest.Source.StartCommandSHA256
	if err = writePersistentPrepared(m.p.Workspace, old); err != nil {
		t.Fatal(err)
	}
	started := observationFixture()
	started.OperationID = c.Target.Manifest.Source.StartOperationID
	started.CommandSHA256 = c.Target.Manifest.Source.StartCommandSHA256
	started.ProfileSHA256 = c.ProfileSHA256
	started.RuntimeProfile = &c.Target.Manifest.Resources
	started.RuntimeProfileSHA256 = c.Target.Manifest.Resources.SHA256()
	started.StartedAt = c.Target.Manifest.CreatedAt
	persistent, err := checkpointDirectory(m.p.Workspace, "persistent")
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(persistent, started.OperationID+".started.json", started); err != nil {
		t.Fatal(err)
	}
	cleanup := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("9", 32), MachineID: c.MachineID, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, StartOperationID: c.Resume.Command.Identity.OperationID, StartCommandSHA256: c.Resume.Command.SHA256(), DiskOwnerOperationID: c.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: c.Successor.Manifest.CheckpointID, ManifestSHA256: c.Successor.Manifest.SHA256()}, {CheckpointID: c.Target.Manifest.CheckpointID, ManifestSHA256: c.Target.Manifest.SHA256()}}}
	result, err := m.CleanupCheckpoint(ctx, cleanup)
	if err != nil || !result.ValidFor(cleanup) {
		t.Fatal("final machine cleanup", err)
	}
	repeated, err := m.CleanupCheckpoint(ctx, cleanup)
	if err != nil || snapshotHash(result) != snapshotHash(repeated) {
		t.Fatal("final machine cleanup replay", err)
	}
	if _, err = VerifyCollectedCheckpointHistory(ctx, m.p.Workspace); err != nil {
		t.Fatal("valid collected final history", err)
	}
	intent, complete := checkpointCollectPaths(m.p.Workspace, c.Target.Manifest.CheckpointID)
	for _, kind := range []string{"missing-completion", "orphan-completion", "foreign", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			var path string
			var original []byte
			switch kind {
			case "missing-completion":
				path = complete
			case "orphan-completion":
				path = intent
			case "foreign":
				path = filepath.Join(filepath.Dir(intent), "foreign.json")
			case "symlink":
				path = filepath.Join(filepath.Dir(intent), strings.Repeat("7", 32)+".intent.json")
			}
			if kind == "missing-completion" || kind == "orphan-completion" {
				original, err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if kind == "symlink" {
				err = os.Symlink(intent, path)
			} else {
				err = os.WriteFile(path, []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyCollectedCheckpointHistory(ctx, m.p.Workspace); err == nil {
				t.Fatal("incomplete or foreign collection history accepted")
			}
			if original != nil {
				err = os.WriteFile(path, original, 0600)
			} else {
				err = os.Remove(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyCollectedCheckpointHistory(ctx, m.p.Workspace); err != nil {
				t.Fatal("exact history restoration refused", err)
			}
		})
	}
}
