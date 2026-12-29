//go:build linux

package hostruntime

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// CKP-10 slice S1: the helper's damage probe on a real published checkpoint
// and, where the test makes one, the source owner's retained disk pair.

func damageProbeFor(c ResumeCommand) CheckpointDamageProbe {
	now := time.Now().UTC()
	return CheckpointDamageProbe{Version: 1, ChallengeID: strings.Repeat("d", 32), Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: c, IssuedAt: now, ExpiresAt: now.Add(CheckpointDamageProbeWindow)}
}

type damageWorkspaceEntry struct {
	path  string
	ino   uint64
	size  int64
	mode  fs.FileMode
	mtime int64
}

// damageWorkspaceTree lists every path under the workspace with its identity, so a
// probe can be shown to change nothing (the lifecycle lock file aside).
func damageWorkspaceTree(t *testing.T, root string) []damageWorkspaceEntry {
	t.Helper()
	var out []damageWorkspaceEntry
	if e := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		rel, _ := filepath.Rel(root, path)
		mtime := info.ModTime().UnixNano()
		if info.IsDir() {
			mtime = 0 // a lock file's creation may touch its parent
		}
		out = append(out, damageWorkspaceEntry{rel, st.Ino, info.Size(), info.Mode(), mtime})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func TestCheckpointDamageProbeDiagnosesAndChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name   string
		class  string
		damage func(t *testing.T, dir string)
	}{
		{"intact", checkpoint.DamageIntact, func(*testing.T, string) {}},
		{"memory", checkpoint.DamageD1, func(t *testing.T, dir string) { changeIntegrityByte(t, filepath.Join(dir, checkpoint.MemoryFileName)) }},
		{"root", checkpoint.DamageD2, func(t *testing.T, dir string) { changeIntegrityByte(t, filepath.Join(dir, checkpoint.RootFileName)) }},
		{"missing-state", checkpoint.DamageD3, func(t *testing.T, dir string) {
			if e := os.Remove(filepath.Join(dir, checkpoint.StateFileName)); e != nil {
				t.Fatal(e)
			}
		}},
		{"legacy", checkpoint.DamageD6, func(t *testing.T, dir string) {
			if e := os.Remove(dir + ".provenance.json"); e != nil {
				t.Fatal(e)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, a := integrityManagerFixture(t)
			dir := filepath.Join(m.p.Workspace, "checkpoint-artifacts", a.Resume.Manifest.CheckpointID)
			c.damage(t, dir)
			before := damageWorkspaceTree(t, m.p.Workspace)
			q := damageProbeFor(a.Resume)
			o, e := m.ProbeCheckpointDamage(context.Background(), q)
			if e != nil || !o.ValidFor(q) || o.SHA256() == "" {
				t.Fatal("damage probe", e)
			}
			if o.Diagnosis.Class != c.class || o.Diagnosis.OwnershipPhase != "source_exited" || o.Diagnosis.OwnershipRevision != 1 {
				t.Fatal("diagnosis", o.Diagnosis.Class, o.Diagnosis.OwnershipPhase)
			}
			// No prepared ownership of the source start in this fixture:
			// the pair cannot be authenticated.
			if o.Diagnosis.SourceRoot.Status == checkpoint.SourceDiskMatches || o.Diagnosis.SourceData.Status == checkpoint.SourceDiskMatches {
				t.Fatal("source pair authenticated without its sealed ownership", o.Diagnosis.SourceRoot)
			}
			after := damageWorkspaceTree(t, m.p.Workspace)
			if len(after) != len(before) {
				t.Fatalf("the probe changed the workspace:\n%v\n%v", before, after)
			}
			for i := range before {
				if before[i] != after[i] && !strings.HasSuffix(before[i].path, ".lock") {
					t.Fatalf("the probe changed %s", before[i].path)
				}
			}
			if _, e = os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", a.Resume.Identity.OperationID+".abort-intent.json")); !os.IsNotExist(e) {
				t.Fatal("the probe wrote a fence", e)
			}
		})
	}
}

// The probe refuses a request it cannot bind: expired, another profile, or a
// trigger S1 does not admit.
func TestCheckpointDamageProbeRefusesUnboundRequests(t *testing.T) {
	m, a := integrityManagerFixture(t)
	ctx := context.Background()
	expired := damageProbeFor(a.Resume)
	expired.IssuedAt = expired.IssuedAt.Add(-time.Minute)
	expired.ExpiresAt = expired.IssuedAt.Add(CheckpointDamageProbeWindow)
	if _, e := m.ProbeCheckpointDamage(ctx, expired); e == nil {
		t.Fatal("expired probe answered")
	}
	other := damageProbeFor(a.Resume)
	other.Resume.ProfileSHA256 = strings.Repeat("0", 64)
	if _, e := m.ProbeCheckpointDamage(ctx, other); e == nil {
		t.Fatal("another profile answered")
	}
	cleanup := damageProbeFor(a.Resume)
	cleanup.Trigger = checkpoint.DamageTriggerCleanup
	if cleanup.Valid() {
		t.Fatal("S1 admitted a cleanup trigger")
	}
	if _, e := m.ProbeCheckpointDamage(ctx, cleanup); e == nil {
		t.Fatal("cleanup trigger answered")
	}
}

// sealSourcePair makes the source start's retained pair: the checkpoint's
// root and data bytes under persistent-disks/<start>/jails/firecracker/
// <start>/root, owned by the runtime user, sealed by a prepared ownership
// record. It returns the jail directory.
func sealSourcePair(t *testing.T, m *PersistentManager, c ResumeCommand) string {
	t.Helper()
	src := c.Manifest.Source
	id := src.StartOperationID
	work := filepath.Join(m.p.Workspace, "persistent-disks", id)
	jail := filepath.Join(work, "jails", "firecracker", id, "root")
	if e := os.MkdirAll(jail, 0700); e != nil {
		t.Fatal(e)
	}
	from := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID)
	for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName} {
		raw, e := os.ReadFile(filepath.Join(from, name))
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(jail, name)
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Chown(path, 61001, 61001); e != nil {
			t.Fatal(e)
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
	prepared := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: id, CommandSHA256: src.StartCommandSHA256, ProfileSHA256: profileHash(m.p), RuntimeProfileSHA256: c.Manifest.Resources.SHA256(), NetworkMode: "isolated_no_nic", RuntimeUID: 61001, RuntimeGID: 61001, BootID: c.Manifest.Compatibility.HostBootID, Helper: ProcessIdentity{PID: 2000000000, StartTicks: 1}, Work: object(work), Jail: object(jail), RootDisk: object(filepath.Join(jail, "root.ext4")), DataDisk: object(filepath.Join(jail, "data.ext4")), Cgroup: ObjectIdentity{Device: 1, Inode: 2}, Namespace: ObjectIdentity{Device: 1, Inode: 3}, RootSize: c.Manifest.Artifacts.Root.Bytes, DataSize: c.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: c.Manifest.CreatedAt}
	if e := writePersistentPrepared(m.p.Workspace, prepared); e != nil {
		t.Fatal(e)
	}
	return jail
}

// §2.3: the source pair matches only when each disk is the sealed inode, the
// runtime owner's 0600 regular file of the manifest's size, and its full
// digest is the manifest's. Each departure is reported, never repaired.
func TestCheckpointDamageProbeSourcePair(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the retained pair is owned by the runtime user; needs root")
	}
	for _, c := range []struct {
		name       string
		root, data string
		change     func(t *testing.T, jail string)
	}{
		{"matches", checkpoint.SourceDiskMatches, checkpoint.SourceDiskMatches, func(*testing.T, string) {}},
		{"data content differs", checkpoint.SourceDiskMatches, checkpoint.SourceDiskDiffers, func(t *testing.T, jail string) {
			f, e := os.OpenFile(filepath.Join(jail, "data.ext4"), os.O_RDWR, 0)
			if e != nil {
				t.Fatal(e)
			}
			var b [1]byte
			f.ReadAt(b[:], 0)
			b[0] ^= 0xff
			if _, e = f.WriteAt(b[:], 0); e != nil {
				t.Fatal(e)
			}
			f.Close()
		}},
		{"root replaced inode", checkpoint.SourceDiskDiffers, checkpoint.SourceDiskMatches, func(t *testing.T, jail string) {
			p := filepath.Join(jail, "root.ext4")
			raw, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(p+".new", raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Chown(p+".new", 61001, 61001); e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(p+".new", p); e != nil {
				t.Fatal(e)
			}
		}},
		{"root mode", checkpoint.SourceDiskDiffers, checkpoint.SourceDiskMatches, func(t *testing.T, jail string) {
			if e := os.Chmod(filepath.Join(jail, "root.ext4"), 0644); e != nil {
				t.Fatal(e)
			}
		}},
		{"data group", checkpoint.SourceDiskMatches, checkpoint.SourceDiskDiffers, func(t *testing.T, jail string) {
			if e := os.Chown(filepath.Join(jail, "data.ext4"), -1, 61002); e != nil {
				t.Fatal(e)
			}
		}},
		{"data owner", checkpoint.SourceDiskMatches, checkpoint.SourceDiskDiffers, func(t *testing.T, jail string) {
			if e := os.Chown(filepath.Join(jail, "data.ext4"), 61002, 61001); e != nil {
				t.Fatal(e)
			}
		}},
		{"data missing", checkpoint.SourceDiskMatches, checkpoint.SourceDiskMissing, func(t *testing.T, jail string) {
			if e := os.Remove(filepath.Join(jail, "data.ext4")); e != nil {
				t.Fatal(e)
			}
		}},
		{"jail replaced", checkpoint.SourceDiskDiffers, checkpoint.SourceDiskDiffers, func(t *testing.T, jail string) {
			previous := jail + ".previous"
			if err := os.Rename(jail, previous); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(jail, 0700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"root.ext4", "data.ext4"} {
				if err := os.Rename(filepath.Join(previous, name), filepath.Join(jail, name)); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"jail missing", checkpoint.SourceDiskMissing, checkpoint.SourceDiskMissing, func(t *testing.T, jail string) {
			if e := os.RemoveAll(jail); e != nil {
				t.Fatal(e)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, a := integrityManagerFixture(t)
			jail := sealSourcePair(t, m, a.Resume)
			c.change(t, jail)
			// The checkpoint's own root is damaged: D2, so the source pair
			// decides whether disk data is preserved.
			changeIntegrityByte(t, filepath.Join(m.p.Workspace, "checkpoint-artifacts", a.Resume.Manifest.CheckpointID, checkpoint.RootFileName))
			q := damageProbeFor(a.Resume)
			o, e := m.ProbeCheckpointDamage(context.Background(), q)
			if e != nil || !o.ValidFor(q) {
				t.Fatal("damage probe", e)
			}
			d := o.Diagnosis
			if d.SourceRoot.Status != c.root || d.SourceData.Status != c.data {
				t.Fatalf("source pair %+v %+v, want %s %s", d.SourceRoot, d.SourceData, c.root, c.data)
			}
			wantSource := ""
			if c.root == checkpoint.SourceDiskMatches && c.data == checkpoint.SourceDiskMatches {
				wantSource = checkpoint.DamageSourceOwnerDisks
			}
			if d.Class != checkpoint.DamageD2 || checkpoint.DamageRecoverySource(d) != wantSource {
				t.Fatal("recovery source", d.Class, checkpoint.DamageRecoverySource(d))
			}
		})
	}
}
