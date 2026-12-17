//go:build linux

package hostruntime

// SNP-58: a snapshot restore interrupted after it published its route and
// before its records were complete rolls forward on the same operation's
// replay, from every process-death point of the restore, and every refusal
// of another spec stays.

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// snp58Replay is the same restore replayed by a restarted helper: a fresh
// fleet, no manager built yet.
func snp58Replay(x *sec90Fleet, s SnapshotRestoreSpec) error {
	in := snapshotRestoreCrashInput{Base: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Spec: s}
	f := in.fleet()
	st, err := f.restoreSnapshot(context.Background(), s, hjSnapshotRestoreLaunch(s))
	if f.runtimeLock != nil {
		f.runtimeLock.Close()
	}
	if err == nil && (st.OperationID != s.OperationID || st.CommandSHA256 != s.CommandSHA256) {
		return errors.New("replay: another operation's status")
	}
	return err
}

// snp58Complete checks the state a completed restore leaves: the route,
// the reference and both records of the spec, the clone verified against
// the manifest (Start's check), the snapshot deletable, and the owner
// accounted once.
func snp58Complete(t *testing.T, x *sec90Fleet, at string) {
	t.Helper()
	want := snapshotRestoreRecord{Spec: x.s, Manifest: x.r.record.Manifest}
	for _, p := range []string{filepath.Join(x.refsDir(), x.id()+".json"), x.marker(restoreMarkerName), x.marker(restorePreparedMarkerName)} {
		raw, err := os.ReadFile(p)
		if err != nil || !snapshotEqual(raw, want) {
			t.Errorf("%s: %s is not the restore's record: %v", at, p, err)
		}
	}
	if err := x.restorePrepared(); err != nil {
		t.Errorf("%s: Start's check of the prepared restore: %v", at, err)
	}
	if err := x.references(); err != nil {
		t.Errorf("%s: the snapshot's delete still refuses: %v", at, err)
	}
	in := snapshotRestoreCrashInput{Base: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Spec: x.s}
	f := in.fleet()
	entries, err := f.entries()
	if err != nil {
		t.Fatalf("%s: routes: %v", at, err)
	}
	v, ok := entries[x.id()]
	if !ok || !sameFleetEntry(v, snapshotRestoreRoute(f.p, x.s, v.RuntimeUID, v.RuntimeGID)) {
		t.Errorf("%s: route %+v is not the restore's", at, v)
	}
	active, retained, err := f.usage(entries)
	if err != nil || active != 1 || retained != 1 {
		t.Errorf("%s: accounting active=%d retained=%d err=%v, want the restored owner once", at, active, retained, err)
	}
}

// Every process death of the restore (the death matrix's points) is
// followed by the same restore's replay, which completes: no replay fails
// closed, no replay reports success without the complete records and the
// verified clone, and a second replay is the same answer.
func TestSnapshotRestoreInterruptedReplayCompletesAtEveryDeath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	deaths := 0
	for at := 0; at < 400; at++ {
		x := newSEC90Fleet(t, sec90FleetNone, false)
		in := snapshotRestoreCrashInput{Base: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Spec: x.s}
		reached, label := hjRunDeathChild(t, hjDeathCase{in, "SHAPEBOX_SNAPSHOT_RESTORE_CRASH", "TestSnapshotRestoreCrashChild", t.TempDir(), nil}, at)
		if label == hjChildPrepare {
			t.Fatalf("child preparation refused at operation %d", at)
		}
		if !reached {
			if at == 0 {
				t.Fatal("child performed no journal operation")
			}
			break
		}
		deaths++
		name := "death before " + label
		for i := 0; i < 2; i++ {
			if err := snp58Replay(x, x.s); err != nil {
				t.Fatalf("%s: replay %d: %v", name, i, err)
			}
		}
		snp58Complete(t, x, name)
	}
	if deaths < 30 {
		t.Fatalf("only %d deaths", deaths)
	}
	t.Logf("%d deaths, every replay completed", deaths)
}

// snp58Interrupt runs the restore with the durable operation (kind, label,
// its n-th occurrence) failing before it runs, as a death there leaves the
// records; a failed write is poisoned to zero length, the torn record a
// death between create and write leaves.
func snp58Interrupt(t *testing.T, x *sec90Fleet, kind, label string, n int) {
	t.Helper()
	seen := 0
	durableHook = func(op durableOp) error {
		if !op.Done && op.Kind == kind && op.Label == label {
			seen++
			if seen == n {
				return errors.New("snp58: interrupted")
			}
		}
		return nil
	}
	err := x.restore()
	durableHook = nil
	// The interrupted helper's runtime lock goes with it.
	if x.f.runtimeLock != nil {
		x.f.runtimeLock.Close()
		x.f.runtimeLock = nil
	}
	if err == nil || seen < n {
		t.Fatalf("interrupt at %s %s #%d: %v (seen %d)", kind, label, n, err, seen)
	}
}

func snp58Size(t *testing.T, p string) int64 {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

func snp58Absent(t *testing.T, p, at string) {
	t.Helper()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("%s: %s exists: %v", at, p, err)
	}
}

// The interrupted states the replay rolls forward from, each built by the
// restore itself, then the replay of the same spec: complete.
func TestSnapshotRestoreInterruptedStatesRollForward(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	cases := []struct {
		name, kind, label string
		n                 int
		torn              func(x *sec90Fleet) string
	}{
		{"torn-route", "write", "", 1, func(x *sec90Fleet) string { return x.routePath() }},
		{"route-only", "mkdir", "owner-workspace", 1, nil},
		{"owner-workspace", "mkdir", "snapshot-restores-dir", 1, nil},
		{"references-dir", "create", "", 2, nil},
		{"torn-reference", "write", "", 2, func(x *sec90Fleet) string { return filepath.Join(x.refsDir(), x.id()+".json") }},
		{"reference", "create", "exclusive:" + restoreMarkerName, 1, nil},
		{"torn-restore", "write", "exclusive:" + restoreMarkerName, 1, func(x *sec90Fleet) string { return x.marker(restoreMarkerName) }},
		{"cloned", "create", "exclusive:" + restorePreparedMarkerName, 1, nil},
		{"torn-prepared", "write", "exclusive:" + restorePreparedMarkerName, 1, func(x *sec90Fleet) string { return x.marker(restorePreparedMarkerName) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			label := c.label
			if label == "" {
				label = "exclusive:" + x.id() + ".json"
			}
			snp58Interrupt(t, x, c.kind, label, c.n)
			if c.torn != nil {
				if got := snp58Size(t, c.torn(x)); got != 0 {
					t.Fatalf("%s: not torn (%d bytes)", c.torn(x), got)
				}
			}
			if _, err := os.Lstat(x.routePath()); err != nil {
				t.Fatalf("no route: %v", err)
			}
			if err := snp58Replay(x, x.s); err != nil {
				t.Fatalf("replay: %v", err)
			}
			snp58Complete(t, x, c.name)
		})
	}
}

// An interrupted restore's replay with another spec of the same operation
// is refused before anything is written, as before: the route binds the
// command, the manifest, the network mode and the runtime profile, and the
// reference (once written) the whole spec.
func TestSnapshotRestoreInterruptedReplayRefusesAnotherSpec(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	restricted := func(s SnapshotRestoreSpec) SnapshotRestoreSpec {
		s.NetworkMode = "restricted_ipv4_egress"
		return s
	}
	command := func(s SnapshotRestoreSpec) SnapshotRestoreSpec {
		s.CommandSHA256 = strings.Repeat("c", 64)
		return s
	}
	machine := func(s SnapshotRestoreSpec) SnapshotRestoreSpec {
		s.Identity.MachineID = strings.Repeat("d", 32)
		return s
	}
	cases := []struct {
		name, kind, label string
		n                 int
		other             func(SnapshotRestoreSpec) SnapshotRestoreSpec
	}{
		{"route-only/network-mode", "mkdir", "owner-workspace", 1, restricted},
		{"route-only/command", "mkdir", "owner-workspace", 1, command},
		{"references-dir/network-mode", "create", "", 2, restricted},
		{"reference/identity", "create", "exclusive:" + restoreMarkerName, 1, machine},
		{"torn-restore/identity", "write", "exclusive:" + restoreMarkerName, 1, machine},
		{"torn-prepared/identity", "write", "exclusive:" + restorePreparedMarkerName, 1, machine},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			label := c.label
			if label == "" {
				label = "exclusive:" + x.id() + ".json"
			}
			snp58Interrupt(t, x, c.kind, label, c.n)
			other := c.other(x.s)
			if !other.Valid() {
				t.Fatal("the other spec is not valid")
			}
			before := treeDigest(t, x.net)
			if err := snp58Replay(x, other); !errors.Is(err, ErrProfileConflict) {
				t.Fatalf("replay of another spec: %v, want ErrProfileConflict", err)
			}
			if after := treeDigest(t, x.net); !maps.Equal(before, after) {
				t.Errorf("the refused replay changed the tree")
			}
			// The same spec still rolls forward.
			if err := snp58Replay(x, x.s); err != nil {
				t.Fatalf("replay: %v", err)
			}
			snp58Complete(t, x, c.name)
		})
	}
}

// A torn route is removed only while the restore wrote nothing after it,
// and only when it is a zero-length record the writer could have created;
// otherwise the route read refuses, as before, and the route stays.
func TestSnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	plant := func(t *testing.T, x *sec90Fleet, mode os.FileMode, content string, uid int) {
		t.Helper()
		if err := os.WriteFile(x.routePath(), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(x.routePath(), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(x.routePath(), uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("canceled", func(t *testing.T) {
		x := newSEC90Fleet(t, sec90FleetNone, false)
		plant(t, x, 0o600, "", 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := x.f.restoreSnapshot(ctx, x.s, func(*PersistentManager) (PersistentStatus, error) {
			t.Fatal("canceled restore dispatched a launch")
			return PersistentStatus{}, nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("restore returned %v, want cancellation", err)
		}
		// Exercise the second check independently, after opening both directories.
		network, err := pinPublicationRoot(x.f.p.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		fleet, err := x.f.openFleetAt(network)
		if err != nil {
			t.Fatal(err)
		}
		defer fleet.Close()
		if err := snapshotRestoreTornRouteAt(ctx, network, fleet, x.id()); !errors.Is(err, context.Canceled) {
			t.Fatalf("repair returned %v, want cancellation", err)
		}
		if info, err := os.Lstat(x.routePath()); err != nil || info.Size() != 0 {
			t.Fatalf("canceled replay changed the torn route: %v, %v", info, err)
		}
		if err := snp58Replay(x, x.s); err != nil {
			t.Fatal(err)
		}
		snp58Complete(t, x, "fresh replay after cancellation")
	})
	cases := []struct {
		name    string
		setup   func(t *testing.T, x *sec90Fleet)
		removed bool
	}{
		{"torn", func(t *testing.T, x *sec90Fleet) { plant(t, x, 0o600, "", 0) }, true},
		{"owner-workspace-exists", func(t *testing.T, x *sec90Fleet) {
			plant(t, x, 0o600, "", 0)
			if err := os.Mkdir(x.ws, 0o700); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"reference-exists", func(t *testing.T, x *sec90Fleet) {
			plant(t, x, 0o600, "", 0)
			if err := os.Mkdir(x.refsDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(x.refsDir(), x.id()+".json"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"mode-0644", func(t *testing.T, x *sec90Fleet) { plant(t, x, 0o644, "", 0) }, false},
		{"mode-0700", func(t *testing.T, x *sec90Fleet) { plant(t, x, 0o700, "", 0) }, false},
		{"foreign-owner", func(t *testing.T, x *sec90Fleet) { plant(t, x, 0o600, "", 1234) }, false},
		{"content", func(t *testing.T, x *sec90Fleet) { plant(t, x, 0o600, "{", 0) }, false},
		{"directory", func(t *testing.T, x *sec90Fleet) {
			if err := os.Mkdir(x.routePath(), 0o700); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"fifo", func(t *testing.T, x *sec90Fleet) {
			if err := unix.Mkfifo(x.routePath(), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(x.routePath(), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"references-symlink", func(t *testing.T, x *sec90Fleet) {
			plant(t, x, 0o600, "", 0)
			other := x.refsDir() + "-other"
			if err := os.Mkdir(other, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(other), x.refsDir()); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			c.setup(t, x)
			err := snp58Replay(x, x.s)
			if c.removed {
				if err != nil {
					t.Fatalf("replay: %v", err)
				}
				snp58Complete(t, x, c.name)
				return
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("replay: %v, want ErrRecoveryRequired", err)
			}
			if _, err := os.Lstat(x.routePath()); err != nil {
				t.Errorf("the route was removed: %v", err)
			}
			snp58Absent(t, x.marker(restoreMarkerName), c.name)
		})
	}
}

// The removal of a torn record is durable before the record is written
// again: its unlink, then the directory's fsync on the directory it was
// read from, then the new record's create.
func TestSnapshotRestoreTornRecordRemovalIsDurableFirst(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct{ name, label, dir string }{
		{"route", "", "fleet"},
		{"restore", restoreMarkerName, ""},
		{"prepared", restorePreparedMarkerName, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			name, dir := c.label, c.dir
			if name == "" {
				name = x.id() + ".json"
			}
			if dir == "" {
				dir = x.id()
			}
			snp58Interrupt(t, x, "write", "exclusive:"+name, 1)
			var ops []durableOp
			durableHook = func(op durableOp) error {
				if op.Done {
					ops = append(ops, op)
				}
				return nil
			}
			err := snp58Replay(x, x.s)
			durableHook = nil
			if err != nil {
				t.Fatalf("replay: %v", err)
			}
			unlink, create := -1, -1
			for i, op := range ops {
				if op.Kind == "unlink" && op.Label == "torn:"+name {
					unlink = i
				}
				if op.Kind == "create" && op.Label == "exclusive:"+name && create < 0 {
					create = i
				}
			}
			if unlink < 0 || create < unlink+2 {
				t.Fatalf("torn unlink of %s at %d, its create at %d (of %d operations)", name, unlink, create, len(ops))
			}
			if sync := ops[unlink+1]; sync.Kind != "dirfsync" || sync.Label != "dir:"+dir {
				t.Fatalf("after the unlink of %s: %s %s, want the directory's fsync", name, sync.Kind, sync.Label)
			}
			snp58Complete(t, x, c.name)
		})
	}
}

// snp58Backend is a live session of the owner, as a launch would leave.
type snp58Backend struct{ err error }

func (b snp58Backend) Inspect(context.Context) (Evidence, error) { return Evidence{}, b.err }
func (b snp58Backend) Stop() error                               { return nil }

// A route with no restore.json is rolled forward only while the owner has
// no launch: an owner the manager inspects (a launch's session) is refused
// as before, and an inspection that fails is that failure; neither writes
// a record.
func TestSnapshotRestoreInterruptedReplayRefusesALaunchedOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct {
		name    string
		inspect error
		want    error
	}{
		{"inspected", nil, ErrProfileConflict},
		{"inspection-fails", ErrBusy, ErrBusy},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			snp58Interrupt(t, x, "create", "exclusive:"+x.id()+".json", 2)
			fleetManagerHook = func(ctx context.Context, p Profile) (*PersistentManager, error) {
				return &PersistentManager{ctx: ctx, p: p, session: snp58Backend{c.inspect}, active: PersistentStatus{OperationID: x.id(), CommandSHA256: x.s.CommandSHA256, State: "running"}}, nil
			}
			err := snp58Replay(x, x.s)
			fleetManagerHook = sec90FleetManager
			if !errors.Is(err, c.want) {
				t.Fatalf("replay: %v, want %v", err, c.want)
			}
			snp58Absent(t, filepath.Join(x.refsDir(), x.id()+".json"), c.name)
			snp58Absent(t, x.marker(restoreMarkerName), c.name)
		})
	}
}

// A restored owner whose workspace or records were removed is not an
// interrupted restore: its replay is refused as before, and nothing is
// cloned or written again.
func TestSnapshotRestoreReplayRefusesARemovedRestore(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct {
		name, stage string
		damage      func(t *testing.T, x *sec90Fleet)
	}{
		{"workspace-removed", sec90FleetRestored, func(t *testing.T, x *sec90Fleet) {
			if err := os.RemoveAll(x.ws); err != nil {
				t.Fatal(err)
			}
		}},
		{"unprepared-workspace-removed", sec90FleetUnprepared, func(t *testing.T, x *sec90Fleet) {
			if err := os.RemoveAll(x.ws); err != nil {
				t.Fatal(err)
			}
		}},
		{"restore-removed", sec90FleetRestored, func(t *testing.T, x *sec90Fleet) {
			if err := os.Remove(x.marker(restoreMarkerName)); err != nil {
				t.Fatal(err)
			}
		}},
		{"restore-truncated", sec90FleetUnprepared, func(t *testing.T, x *sec90Fleet) {
			if err := os.Truncate(x.marker(restoreMarkerName), 0); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newSEC90Fleet(t, c.stage, false)
			c.damage(t, x)
			if x.f.runtimeLock != nil {
				x.f.runtimeLock.Close()
				x.f.runtimeLock = nil
			}
			for attempt := 1; attempt <= 2; attempt++ {
				if err := snp58Replay(x, x.s); !errors.Is(err, ErrProfileConflict) {
					t.Fatalf("replay %d: %v, want ErrProfileConflict", attempt, err)
				}
				if strings.HasSuffix(c.name, "workspace-removed") {
					snp58Absent(t, x.ws, c.name)
					in := snapshotRestoreCrashInput{Base: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Spec: x.s}
					f := in.fleet()
					entries, err := f.entries()
					if err != nil {
						t.Fatal(err)
					}
					if _, _, err = f.usage(entries); err == nil {
						t.Fatal("accounting accepted missing workspace")
					}
					snp58Absent(t, x.ws, c.name)
				}
			}
			if raw, err := os.ReadFile(x.marker(restoreMarkerName)); err == nil && len(raw) > 0 {
				t.Errorf("the refused replay wrote restore.json")
			}
			if _, err := os.Lstat(x.marker(restorePreparedMarkerName)); err == nil && c.stage == sec90FleetUnprepared {
				t.Errorf("the refused replay wrote restore-prepared.json")
			}
		})
	}
}

// The not-started proof of a route whose owner workspace was missing reads
// the reference journal below the network workspace: a journal it cannot
// open as a directory there (a symlink) is not an absent reference, and the
// replay is ErrProfileConflict, before anything is written.
func TestSnapshotRestoreNotStartedRefusesAnUnreadableReferenceJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	x := newSEC90Fleet(t, sec90FleetNone, false)
	snp58Interrupt(t, x, "mkdir", "owner-workspace", 1)
	other := x.refsDir() + "-other"
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(other), x.refsDir()); err != nil {
		t.Fatal(err)
	}
	// The fleet creates the missing workspace before the proof reads the
	// references (a restore that died before its workspace).
	if err := snp58Replay(x, x.s); !errors.Is(err, ErrProfileConflict) {
		t.Fatalf("replay: %v, want ErrProfileConflict", err)
	}
	snp58Absent(t, filepath.Join(other, x.id()+".json"), "references-symlink")
	snp58Absent(t, x.marker(restoreMarkerName), "references-symlink")
}
