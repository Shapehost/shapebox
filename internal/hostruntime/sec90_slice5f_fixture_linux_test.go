//go:build linux

package hostruntime

// SEC-90 slice 5f: the fleet fixture of the slice's tests and of its
// opt-in crash sequence (sec90_slice5f_hj_linux_test.go). It uses only
// functions the slice's first commit already had, so the sequence also runs
// on that base.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The fixture's stages.
const (
	// sec90FleetNone: the network workspace, an empty fleet directory and
	// the ready paired snapshot.
	sec90FleetNone = "none"
	// sec90FleetRestored: none, then the restore ran (route, reference,
	// restore.json, restore-prepared.json).
	sec90FleetRestored = "restored"
	// sec90FleetUnprepared: restored, without restore-prepared.json (a
	// restore interrupted after its clone).
	sec90FleetUnprepared = "unprepared"
	// sec90FleetRouted: the owner's route only, no owner workspace and no
	// manager built yet: the fleet creates the workspace (managerAt).
	sec90FleetRouted = "routed"
)

// sec90Fleet is a fleet fixture on inventoryRestore's root (a root-owned
// network workspace below /root): one owner restored from a paired snapshot,
// and the paths of the directories the operations pin and open. path
// selects the path forms. The fleet builds its owners' managers through
// fleetManagerHook (sec90FleetManager): their profile check needs the pinned
// Firecracker release, which the fixture does not have.
type sec90Fleet struct {
	r                  *inventoryRestore
	f                  *PersistentFleet
	s                  SnapshotRestoreSpec
	net, fleet, ws     string
	path               bool
	genuineFleet       *os.File
	genuineNet         *os.File
	snapshotRecordSeen snapshotRecord
}

func newSEC90Fleet(t *testing.T, stage string, path bool) *sec90Fleet {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := newInventoryRestore(t)
	x := &sec90Fleet{r: r, f: r.fleet, s: r.record.Spec, net: r.root, fleet: r.fleet.dir, ws: r.mp.Workspace, path: path}
	x.f.ctx = context.Background()
	x.f.qualification = sec90FleetLane(x.f.p)
	delete(x.f.managers, x.id())
	fleetManagerHook = sec90FleetManager
	t.Cleanup(func() { fleetManagerHook = nil })
	if err := os.MkdirAll(x.fleet, 0o700); err != nil {
		t.Fatal(err)
	}
	x.plantSnapshot(t)
	switch stage {
	case sec90FleetNone:
	case sec90FleetRestored, sec90FleetUnprepared:
		if _, err := x.f.restoreSnapshot(context.Background(), x.s, x.start); err != nil {
			t.Fatal("restore", err)
		}
		if stage == sec90FleetUnprepared {
			if err := os.Remove(x.marker(restorePreparedMarkerName)); err != nil {
				t.Fatal(err)
			}
		}
	case sec90FleetRouted:
		r.route(t)
		if err := os.Remove(x.ws); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("stage %q", stage)
	}
	x.genuineFleet = sec90Genuine(t, x.fleet)
	x.genuineNet = sec90Genuine(t, x.net)
	return x
}

func (x *sec90Fleet) id() string                { return x.s.OperationID }
func (x *sec90Fleet) refsDir() string           { return filepath.Join(x.net, snapshotRestoreDirectory) }
func (x *sec90Fleet) pairedDir() string         { return filepath.Join(x.net, "paired-snapshots") }
func (x *sec90Fleet) routePath() string         { return filepath.Join(x.fleet, x.id()+".json") }
func (x *sec90Fleet) marker(name string) string { return filepath.Join(x.ws, name) }
func (x *sec90Fleet) jail() string {
	return filepath.Join(x.ws, "persistent-disks", x.id(), "jails", "firecracker", x.id(), "root")
}

// plantSnapshot publishes the ready paired snapshot the restore clones: its
// pair, its seals and its intent and ready records, as the capture leaves
// them.
func (x *sec90Fleet) plantSnapshot(t *testing.T) {
	t.Helper()
	dir := x.pairedDir()
	rec := snapshotRecord{Command: x.r.record.Manifest.Command, Manifest: x.r.record.Manifest}
	id := rec.Command.SnapshotID
	if err := os.MkdirAll(filepath.Join(dir, id), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"root.ext4", "data.ext4"} {
		if err := os.WriteFile(filepath.Join(dir, id, n), inventoryRestoreDisk, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seals, err := snapshotPair(context.Background(), dir, rec)
	if err != nil {
		t.Fatal("snapshot pair", err)
	}
	rec.Root, rec.Data = seals.Root, seals.Data
	if !rec.valid() {
		t.Fatal("snapshot fixture")
	}
	if err = snapshotWrite(filepath.Join(dir, id), "seals.json", seals); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{".intent.json", ".ready.json"} {
		if err = snapshotWrite(dir, id+s, rec); err != nil {
			t.Fatal(err)
		}
	}
	x.snapshotRecordSeen = rec
}

// sec90FleetLane is the fixture's qualification lane: idle, and with a
// capacity check that accepts, so the fleet's admission (whose host check
// needs a writable XFS workspace) runs on the fixture's workspace.
func sec90FleetLane(p Profile) *qualificationLane {
	return &qualificationLane{profile: p, capacity: func(string, int64, int64) error { return nil }, residue: func(context.Context, Profile) error { return nil }, done: make(chan struct{})}
}

// sec90FleetManager is the fixture's fleetManagerHook: the owner's manager
// with its profile, unchecked and with no session.
func sec90FleetManager(ctx context.Context, p Profile) (*PersistentManager, error) {
	return &PersistentManager{ctx: ctx, p: p}, nil
}

// start is the restore's launch in the fixture: the fleet has no runtime.
func (x *sec90Fleet) start(*PersistentManager) (PersistentStatus, error) {
	return PersistentStatus{OperationID: x.id(), CommandSHA256: x.s.CommandSHA256, State: "restored"}, nil
}
