//go:build linux

package hostruntime

// SEC-82: the runtime hostile record cases SEC-65 did not reach. Three more
// helper readers go through hostpathtest.RunRecords: the ordinary cleanup's
// pinned shard tree walk (as distinct from its journal records) and two
// readers that share readJournalFile without their own fixture (the fleet
// route records and the workspace base-profile binding). Every SEC-65 and
// SEC-82 helper reader then goes through hostpathtest.RunAncestorRaces,
// which exchanges each ancestor directory of the record, and the root, with a
// symlink to a faithful copy while the reader runs.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// sec82CleanupShardTreeReader walks one checkpoint shard of an ordinary
// cleanup (ordinaryCleanupShardTree, as ordinaryCleanupRemaining does) and
// compares it with the objects recorded at build time, the way the cleanup
// compares a shard with its plan (disposalMetadataMatches): a different
// tree is refused with ErrRecoveryRequired.
func sec82CleanupShardTreeReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	id := hostpathtest.ValidID
	dir := filepath.Join(root, "checkpoint-artifacts", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "root.ext4"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("sec82 "+name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shard := ordinaryCleanupShard{Version: 1, Kind: "checkpoint", ID: id}
	walk := func() ([]resumeRetirementObject, error) {
		fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		tree, err := ordinaryCleanupShardTree(context.Background(), fd, shard, uint32(os.Getuid()))
		if err != nil {
			return nil, err
		}
		defer tree.Close()
		return tree.Inventory(), nil
	}
	want, err := walk()
	if err != nil || len(want) != 3 {
		t.Fatalf("shard tree: %d objects, %v", len(want), err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, "root.ext4"), Nlink: true, Refused: sec65Recovery, Read: func() error {
		got, err := walk()
		if err == nil && !disposalMetadataMatches(want, got, false) {
			return ErrRecoveryRequired
		}
		return err
	}}
}

// sec82FleetRoutesReader reads the fleet route records (PersistentFleet
// entries, the lookup every fleet operation starts from) over one route
// written by the route writer.
func sec82FleetRoutesReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	fleetDir := filepath.Join(root, "fleet")
	if err := os.Mkdir(fleetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("b", 64)
	base := Profile{Workspace: root, Kernel: Artifact{SHA256: hash}, RootFS: Artifact{SHA256: hash}, DataDisk: Artifact{SHA256: hash}, Firecracker: Artifact{SHA256: hash}, Jailer: Artifact{SHA256: hash}}
	shape := retainedSourceShape()
	owner := hostpathtest.ValidID
	limits := FleetLimits{UIDBase: 100000, GIDBase: 100000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 1 << 20}
	entry := fleetEntry{Version: 1, OperationID: owner, Owner: owner, CommandSHA256: hash, ProfileSHA256: profileHash(base), RuntimeProfile: cloneRuntimeProfile(&shape), RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, NetworkMode: "isolated_no_nic"}
	if err := writeExclusive(fleetDir, owner+".json", entry); err != nil {
		t.Fatal(err)
	}
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: fleetDir, limits: limits, managers: map[string]*PersistentManager{}}
	return hostpathtest.Record{Root: root, Target: filepath.Join(fleetDir, owner+".json"), Refused: sec65Recovery, Read: func() error {
		entries, err := f.entries()
		if err == nil && (len(entries) != 1 || snapshotHash(entries[owner]) != snapshotHash(entry)) {
			return fmt.Errorf("fleet read a different route: %+v", entries)
		}
		return err
	}}
}

// sec82WorkspaceBindingReader re-binds a fleet workspace (bindFleetWorkspace,
// as NewPersistentFleet does at every helper start) over the base-profile
// binding it wrote on first use.
func sec82WorkspaceBindingReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	hash := strings.Repeat("b", 64)
	shape := retainedSourceShape()
	p := Profile{Workspace: root, Kernel: Artifact{SHA256: hash}, RootFS: Artifact{SHA256: hash}, DataDisk: Artifact{SHA256: hash}, Firecracker: Artifact{SHA256: hash}, Jailer: Artifact{SHA256: hash}, RuntimeProfile: cloneRuntimeProfile(&shape), RuntimeProfileSHA256: shape.SHA256()}
	if err := bindFleetWorkspace(p); err != nil {
		t.Fatal("bind", err)
	}
	target := filepath.Join(root, "runtime-base-profile.json")
	if _, err := os.Lstat(target); err != nil {
		t.Fatal("binding not written", err)
	}
	return hostpathtest.Record{Root: root, Target: target, Refused: func(err error) bool {
		return sec65Recovery(err) || errors.Is(err, ErrProfileConflict)
	}, Read: func() error { return bindFleetWorkspace(p) }}
}

func sec82Readers() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "ordinary-cleanup-shard-tree", NeedsRoot: true, Build: sec82CleanupShardTreeReader},
		{Name: "fleet-route-records", Build: sec82FleetRoutesReader},
		{Name: "workspace-base-profile-binding", Build: sec82WorkspaceBindingReader},
	}
}

func TestSEC82HostileRecordsRefusedByMoreHelperReaders(t *testing.T) {
	hostpathtest.RunRecords(t, sec82Readers())
}

// sec82AncestorRaceDefects lists the helper readers known to lose the
// ancestor or root exchange race: they check a directory and then open below
// it by path.
var sec82AncestorRaceDefects = map[string]string{
	"network-pool-claims":            "SEC-86: checks the directory, then opens the record below it by path",
	"guest-exec-intents":             "SEC-86: checks the directory, then opens the record below it by path",
	"guest-file-intents":             "SEC-86: checks the directory, then opens the record below it by path",
	"resume-retirement-plan":         "SEC-86: checks the directory, then opens the record below it by path",
	"fleet-route-records":            "SEC-86: checks the directory, then opens the record below it by path",
	"workspace-base-profile-binding": "SEC-86: checks the directory, then opens the record below it by path",
}

func TestSEC82AncestorAndRootRacesAgainstHelperReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, append(sec65Readers(), sec82Readers()...), sec82AncestorRaceDefects)
}

// SEC-85: entries() refuses a fleet directory or workspace that is no longer
// the directory NewPersistentFleet checked: a symlink, another owner's
// directory, or one that is group- or other-writable. The restored tree reads
// again.
func TestSEC85FleetEntriesRefuseReplacedDirectories(t *testing.T) {
	fx := sec82FleetRoutesReader(t)
	fleet := filepath.Join(fx.Root, "fleet")
	if err := fx.Read(); err != nil {
		t.Fatal("control", err)
	}
	moved := filepath.Join(filepath.Dir(fx.Root), "moved")
	cases := []struct {
		name          string
		root          bool
		plant, revert func() error
	}{
		{name: "fleet-symlink", plant: func() error {
			if err := os.Rename(fleet, moved); err != nil {
				return err
			}
			return os.Symlink(moved, fleet)
		}, revert: func() error {
			if err := os.Remove(fleet); err != nil {
				return err
			}
			return os.Rename(moved, fleet)
		}},
		{name: "workspace-symlink", plant: func() error {
			if err := os.Rename(fx.Root, moved); err != nil {
				return err
			}
			return os.Symlink(moved, fx.Root)
		}, revert: func() error {
			if err := os.Remove(fx.Root); err != nil {
				return err
			}
			return os.Rename(moved, fx.Root)
		}},
		{name: "fleet-group-writable", plant: func() error { return os.Chmod(fleet, 0o770) }, revert: func() error { return os.Chmod(fleet, 0o700) }},
		{name: "workspace-other-writable", plant: func() error { return os.Chmod(fx.Root, 0o702) }, revert: func() error { return os.Chmod(fx.Root, 0o700) }},
		{name: "fleet-foreign-owner", root: true, plant: func() error { return os.Lchown(fleet, 65534, 65534) }, revert: func() error { return os.Lchown(fleet, os.Getuid(), os.Getgid()) }},
		{name: "workspace-foreign-owner", root: true, plant: func() error { return os.Lchown(fx.Root, 65534, 65534) }, revert: func() error { return os.Lchown(fx.Root, os.Getuid(), os.Getgid()) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root && os.Geteuid() != 0 {
				t.Skip("needs root")
			}
			if err := c.plant(); err != nil {
				t.Fatal(err)
			}
			err := fx.Read()
			if rerr := c.revert(); rerr != nil {
				t.Fatal(rerr)
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("entries over a %s: %v, want ErrRecoveryRequired", c.name, err)
			}
			if err = fx.Read(); err != nil {
				t.Errorf("restored tree: %v", err)
			}
		})
	}
}
