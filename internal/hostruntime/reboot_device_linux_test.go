package hostruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/fsidentity"
)

const testWorkspaceUUID = "20261212-1111-2222-3333-444444444444"

func TestRebootDeviceRegistration(t *testing.T) {
	g, c, _ := rebootFixture()
	r := c.Registration
	r.OldGeneration.WorkspaceDevice ^= 16
	r.OldGeneration.WorkspaceFilesystemUUID = testWorkspaceUUID
	r.CurrentGeneration.WorkspaceFilesystemUUID = testWorkspaceUUID
	r.OldGenerationSHA256 = r.OldGeneration.hash()
	r.CurrentGenerationSHA256 = r.CurrentGeneration.hash()
	if !r.ValidFor(g) {
		t.Fatal("renumbered registration refused")
	}
	now := r.CurrentGeneration
	now.WorkspaceDevice ^= 32
	now.BootID = "20261212-aaaa-bbbb-cccc-000000000003"
	p := RebootRecoveryPolicy{StateDirectory: "/other", StateDirectoryIdentity: ObjectIdentity{now.WorkspaceDevice, g.FleetDirectory.Identity.Inode}, AllowedParents: []string{r.Root.AllowedParent.Path}, NodeID: r.NodeID, PublicKey: "key"}
	if p.allowsRootOnDevice(r, g, now) == nil {
		t.Fatal("registry aliases fleet after reboot")
	}
	p.StateDirectoryIdentity.Inode += 123
	if err := p.allowsRootOnDevice(r, g, now); err != nil {
		t.Fatal(err)
	}
	r.CurrentGeneration.WorkspaceFilesystemUUID = now.BootID
	r.CurrentGenerationSHA256 = r.CurrentGeneration.hash()
	if r.ValidFor(g) {
		t.Fatal("different UUID accepted")
	}
}

func TestRebootDeviceInventory(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	p := add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	live := q.OldGeneration.WorkspaceDevice
	old := live ^ 16
	q.OldGeneration.WorkspaceFilesystemUUID = testWorkspaceUUID
	q.OldGeneration.WorkspaceDevice = old
	p.Work.Device, p.Jail.Device, p.RootDisk.Device, p.DataDisk.Device = old, old, old, old
	base := "fleet/" + owner + "/persistent-ownership/" + owner
	inventoryJSON(t, q.FleetProfile.Workspace, base+".prepared.json", p)
	var launch LaunchedOwnership
	b, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, base+".launched.json"))
	if e != nil || json.Unmarshal(b, &launch) != nil {
		t.Fatal("fixture")
	}
	launch.PreparedSHA256, e = p.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	launch.Executable.Device = old
	inventoryJSON(t, q.FleetProfile.Workspace, base+".launched.json", launch)
	stamp := fsidentity.Stamp{BootID: "20261212-aaaa-bbbb-cccc-000000000003", FilesystemUUID: testWorkspaceUUID}
	inspect := func() (RecoveryGraph, error) {
		return inspectRecoveryInventoryWithStamp(context.Background(), q, func(fd int, dev uint64) (fsidentity.Stamp, error) {
			if dev != live {
				t.Fatal("observed wrong device")
			}
			return stamp, nil
		}, func(g RecoveryGraph, check func() error) error { return check() }, nil)
	}
	graph, e := inspect()
	if e != nil {
		t.Fatal(e)
	}
	if graph.FleetDirectory.Identity.Device != live || graph.Nodes[0].Identity.Device != live {
		t.Fatal("graph contains stale device")
	}
	// Inspect the original registered descriptor after a second reboot.
	registered := q.OldGeneration
	registered.BootID = "20261212-aaaa-bbbb-cccc-000000000002"
	registered.WorkspaceDevice = live ^ 32
	q.registrationGeneration = &registered
	q.Root.AllowedParent.Identity.Device = registered.WorkspaceDevice
	q.Root.Components[0].Identity.Device = registered.WorkspaceDevice
	replay, e := inspect()
	if e != nil || replay.FleetDirectory.Identity.Device != registered.WorkspaceDevice {
		t.Fatalf("third boot reinspection: %v", e)
	}
	q.Root.AllowedParent.Identity.Device = live
	q.Root.Components[0].Identity.Device = live
	q.registrationGeneration = nil
	stamp.BootID = q.OldGeneration.BootID
	if _, e := inspect(); e == nil {
		t.Fatal("same boot renumbering")
	}
	stamp.BootID = "20261212-aaaa-bbbb-cccc-000000000003"
	stamp.FilesystemUUID = stamp.BootID
	if _, e := inspect(); e == nil {
		t.Fatal("filesystem changed")
	}
	q.OldGeneration.WorkspaceFilesystemUUID = ""
	if _, e := inspect(); e == nil {
		t.Fatal("legacy device changed")
	}
}

func TestRebootDeviceCollectionProcessPins(t *testing.T) {
	proc := t.TempDir()
	pid := filepath.Join(proc, "2147483647")
	if e := os.MkdirAll(filepath.Join(pid, "fd"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(pid, "status"), []byte("Uid: 0"), 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.Open(proc)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	file := filepath.Join(pid, "fd", "7")
	if e = os.WriteFile(file, nil, 0600); e != nil {
		t.Fatal(e)
	}
	id := inventoryObject(t, file)
	recorded := []RebootCollectionResource{{Identity: ObjectIdentity{id.Device ^ 16, id.Inode}}}
	live, e := collectionLiveResources(int(root.Fd()), recorded)
	if e != nil || live[0].Identity != id || recorded[0].Identity.Device == id.Device {
		t.Fatal("intent translation", e)
	}
	check := func(want string) {
		err := rebootCollectionRuntimeAbsent(context.Background(), proc, live, nil)
		if refusal, ok := err.(*RecoveryInventoryRefusal); !ok || refusal.Reason != want {
			t.Fatalf("want %s, got %v", want, err)
		}
	}
	check("collection_descriptor_pin")
	if e = os.Remove(file); e != nil {
		t.Fatal(e)
	}
	maps := fmt.Sprintf("0-1 r--p 00000000 %x:%x %d", unix.Major(id.Device), unix.Minor(id.Device), id.Inode)
	if e = os.WriteFile(filepath.Join(pid, "maps"), []byte(maps), 0600); e != nil {
		t.Fatal(e)
	}
	check("collection_mapped_pin")
}
