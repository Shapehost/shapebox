//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDamageStagePins(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("staged copies require root and runtime ownership")
	}
	for _, fault := range []string{"plain", "initrd", "extra", "replaced", "mode", "alias", "missing", "parent", "canceled", "wrong_name", "changed", "guard_valid", "guard_replaced", "guard_disk"} {
		t.Run(fault, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			base := t.TempDir()
			artifact := func(name string) Artifact {
				t.Helper()
				path := filepath.Join(base, name)
				data := []byte("boot artifact " + name)
				must(os.WriteFile(path, data, 0600))
				return Artifact{Path: path, SHA256: generationDigest(data)}
			}
			p := Profile{
				Workspace: filepath.Join(base, "workspace"), UID: 61001, GID: 61001,
				Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("vmlinux"),
			}
			if fault != "plain" {
				initrd := artifact("initrd")
				p.Initrd = &initrd
			}
			id := strings.Repeat("a", 32)
			work := filepath.Join(p.Workspace, "persistent-disks", id)
			jail := filepath.Join(work, "jails", "firecracker", id, "root")
			must(os.MkdirAll(jail, 0700))
			must(os.Mkdir(filepath.Join(p.Workspace, damageAllocationJournal), 0700))
			for _, name := range []string{"root.ext4", "data.ext4"} {
				path := filepath.Join(jail, name)
				must(os.WriteFile(path, []byte(name), 0600))
				must(os.Chown(path, int(p.UID), int(p.GID)))
			}
			stage, err := newDamageStage(p, id)
			must(err)
			defer stage.close()
			ctx := stage.copyContext(context.Background())
			fc := filepath.Join(work, "firecracker")
			must(copyPinned(ctx, p.Firecracker, fc, 0555, 0, 0))
			must(copyPinned(ctx, p.Jailer, filepath.Join(work, "jailer"), 0555, 0, 0))
			for _, item := range bootArtifacts(p) {
				if item.name == "vmlinux" || item.name == "initrd" {
					must(copyPinned(ctx, item.a, filepath.Join(jail, item.name), 0600, p.UID, p.GID))
				}
			}
			must(os.Mkdir(filepath.Join(p.Workspace, "persistent-ownership"), 0700))
			must(stage.check(ctx))

			kernel := filepath.Join(jail, "vmlinux")
			switch fault {
			case "guard_valid", "guard_replaced", "guard_disk":
				checkDamageStageAuthorization(t, ctx, stage, fc, fault)
				return
			case "plain", "initrd":
				must(stage.check(ctx))
				return
			case "extra":
				must(os.WriteFile(filepath.Join(jail, "extra"), []byte("x"), 0600))
			case "replaced":
				// Exactly the same bytes and permissions, but a different inode.
				must(os.Rename(fc, filepath.Join(base, "old-fc")))
				must(copyPinned(context.Background(), p.Firecracker, fc, 0555, 0, 0))
			case "mode":
				must(os.Chmod(filepath.Join(work, "jailer"), 0755))
			case "alias":
				must(os.Link(kernel, filepath.Join(base, "alias")))
			case "missing":
				must(os.Remove(filepath.Join(jail, "initrd")))
			case "parent":
				// Replace only an intermediate directory. Preserve the jail,
				// work and all artifact names and inodes.
				parent := filepath.Join(work, "jails")
				old := filepath.Join(base, "old-jails")
				must(os.Rename(parent, old))
				must(os.Mkdir(parent, 0700))
				must(os.Rename(filepath.Join(old, "firecracker"), filepath.Join(parent, "firecracker")))
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				if err := stage.check(canceled); !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled stage check returned %v", err)
				}
				return
			case "wrong_name":
				must(os.Rename(filepath.Join(jail, "data.ext4"), filepath.Join(jail, "other.ext4")))
			case "changed":
				// Preserve the kernel inode and size.
				must(os.WriteFile(kernel, []byte("boot artifact VMLINUX"), 0600))
			}
			if err := stage.check(ctx); err == nil {
				t.Fatalf("accepted %s stage", fault)
			}
		})
	}
}

func damageStageSession(t *testing.T, stage *damageStage, o PersistentOwnership) (*persistentSession, PersistentContainment) {
	t.Helper()
	p := stage.p
	id := stage.id
	o.OperationID = id
	o.ProfileSHA256 = profileHash(p)
	o.RuntimeUID, o.RuntimeGID = p.UID, p.GID
	o.RuntimeProfileSHA256 = p.RuntimeShape().SHA256()
	o.NetworkMode = persistentNetworkMode(p)
	maximum := p.RuntimeShape().DiskMiB << 20
	var err error
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	o.Work, _, err = ownershipObjectFD(stage.dirs[2])
	must(err)
	o.Jail, _, err = ownershipObjectFD(stage.dirs[6])
	must(err)
	o.RootDisk, o.RootSize, err = ownershipDiskAt(stage.dirs[6], "root.ext4", p.UID, p.GID, maximum)
	must(err)
	o.DataDisk, o.DataSize, err = ownershipDiskAt(stage.dirs[6], "data.ext4", p.UID, p.GID, maximum)
	must(err)
	hash, err := o.SHA256()
	must(err)
	u := persistentUnspawned{Version: 1, Scope: "persistent_linux_unspawned", OperationID: id, CommandSHA256: o.CommandSHA256, BootID: o.BootID, Helper: o.Helper, RecordedAt: o.PreparedAtUTC}
	c := PersistentContainment{Version: 1, OperationID: id, CommandSHA256: o.CommandSHA256, PreparedSHA256: hash, HostBootID: o.BootID, Helper: o.Helper, Cgroup: o.Cgroup, Policy: "atomic-cgroupfd-v1", RecordedAt: o.PreparedAtUTC.Add(time.Second)}
	for suffix, record := range map[string]any{unspawnedSuffix: u, ".prepared.json": o, ".containment.json": c} {
		writeUnspawnedFixtureRecord(t, p.Workspace, id+suffix, record)
	}
	session := &persistentSession{p: p, id: id, ownership: o, unspawned: true, unspawnedRecord: &u}
	return session, c
}

func checkDamageStageAuthorization(t *testing.T, ctx context.Context, stage *damageStage, fc, fault string) {
	t.Helper()
	_, o := ownershipFixture(t)
	session, c := damageStageSession(t, stage, o)
	p, id := stage.p, stage.id
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	called := false
	err := session.guardDamageSpawn(c, stage, func(context.Context) error {
		called = true
		switch fault {
		case "guard_replaced":
			must(os.Rename(fc, filepath.Join(filepath.Dir(p.Workspace), "held-fc")))
			must(copyPinned(context.Background(), p.Firecracker, fc, 0555, 0, 0))
		case "guard_disk":
			path := filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root", "data.ext4")
			must(os.Rename(path, filepath.Join(filepath.Dir(p.Workspace), "held-data")))
			must(os.WriteFile(path, []byte("data.ext4"), 0600))
			must(os.Chown(path, int(p.UID), int(p.GID)))
		}
		return nil
	})(ctx)
	want := fault == "guard_valid"
	if !called || (err == nil) != want || session.unspawned == want {
		t.Fatalf("guard called=%v unspawned=%v err=%v", called, session.unspawned, err)
	}
	_, err = os.Stat(filepath.Join(p.Workspace, "persistent-ownership", id+unspawnedSuffix))
	if want && !os.IsNotExist(err) || !want && err != nil {
		t.Fatal("unexpected marker state", err)
	}
}
