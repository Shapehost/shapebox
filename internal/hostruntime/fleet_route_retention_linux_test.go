//go:build linux

package hostruntime

// Release-N tests of fleet route retention (docs/fleet-route-retention.md
// §3.3, §3.4, §7): every state the retirement steps can leave (T0 live only,
// T1 live and copy, T2 copy only) is read by the fleet's readers exactly as
// designed, every damaged state fails closed, and the root history budget
// refuses new launches before the reboot inventory bound.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type fleetRetentionFixture struct {
	f *PersistentFleet
	// owner A: owner route, restart A1 (stopped), restart A2 (stopped).
	// owner C: owner route and one restart C1 (stopped), so retiring C1
	// leaves C with only its owner route live.
	a, a1, a2, c, c1 string
	routes           map[string]fleetEntry
}

func newFleetRetentionFixture(t *testing.T) *fleetRetentionFixture {
	t.Helper()
	f := fleetTestFixture(t)
	x := &fleetRetentionFixture{f: f, a: strings.Repeat("1", 32), a1: strings.Repeat("3", 32), a2: strings.Repeat("4", 32), c: strings.Repeat("5", 32), c1: strings.Repeat("6", 32), routes: map[string]fleetEntry{}}
	for _, r := range [][2]string{{x.a, x.a}, {x.a, x.a1}, {x.a, x.a2}, {x.c, x.c}, {x.c, x.c1}} {
		v := fleetTestRoute(t, f, r[0], r[1])
		x.routes[r[1]] = v
		fleetTestTerminal(t, f.managers[r[0]], v, true)
	}
	return x
}

func (x *fleetRetentionFixture) victims(t *testing.T, ids ...string) []fleetRouteVictim {
	t.Helper()
	var out []fleetRouteVictim
	for _, id := range ids {
		raw, err := os.ReadFile(filepath.Join(x.f.dir, id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fleetRouteVictim{Owner: x.routes[id].Owner, OperationID: id, Raw: raw})
	}
	return out
}

// toState brings the victims to T1 (copies only) or T2 (full retirement).
func (x *fleetRetentionFixture) toState(t *testing.T, state string, ids ...string) {
	t.Helper()
	victims := x.victims(t, ids...)
	switch state {
	case "T0":
	case "T1":
		fd, err := unix.Open(x.f.dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		byOwner := map[string][]fleetRouteVictim{}
		for _, v := range victims {
			byOwner[v.Owner] = append(byOwner[v.Owner], v)
		}
		for owner, vs := range byOwner {
			if err = retireFleetRouteCopies(fd, owner, vs); err != nil {
				t.Fatal(err)
			}
		}
	case "T2":
		if err := retireFleetRoutes(context.Background(), x.f.dir, victims); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal(state)
	}
}

func fleetRouteExists(t *testing.T, f *PersistentFleet, id string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(f.dir, id+".json"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// TestFleetRouteRetirementMidpointReaders is the reader side of the matrix
// rows (§3.4): in T0, T1 and T2 every reader in this release accepts the
// state and gives the T0 answer, and no class A writer routes a retired
// operation again.
func TestFleetRouteRetirementMidpointReaders(t *testing.T) {
	ctx := context.Background()
	var baseline fleetResources
	var baseActive, baseRetained int64
	for _, state := range []string{"T0", "T1", "T2"} {
		t.Run(state, func(t *testing.T) {
			x := newFleetRetentionFixture(t)
			f := x.f
			x.toState(t, state, x.a1, x.c1)
			entries, err := f.entries()
			if err != nil {
				t.Fatal("fleet entries", err)
			}
			if _, live := entries[x.a1]; live != (state != "T2") {
				t.Fatal("live route state", state, live)
			}
			active, retained, resources, err := f.resourceUsage(entries)
			if err != nil {
				t.Fatal("accounting", err)
			}
			if state == "T0" {
				baseline, baseActive, baseRetained = resources, active, retained
			} else if resources != baseline || active != baseActive || retained != baseRetained {
				t.Fatalf("accounting changed in %s: %+v %d %d, want %+v %d %d", state, resources, active, retained, baseline, baseActive, baseRetained)
			}
			for _, id := range []string{x.a1, x.c1} {
				v, raw, found, err := f.retiredRoute(entries, x.routes[id].Owner, id)
				if err != nil || found != (state != "T0") {
					t.Fatal("retired route read", state, found, err)
				}
				if found && (!sameFleetEntry(v, x.routes[id]) || len(raw) == 0) {
					t.Fatal("retired route differs", v)
				}
			}
			// W1: a start replaying a retired operation's id never creates
			// an owner route for it.
			if _, err = f.StartProfile(ctx, x.c1, x.routes[x.c1].CommandSHA256, "isolated_no_nic", nil); !errors.Is(err, ErrProfileConflict) {
				t.Fatal("start of a retired id", err)
			}
			if fleetRouteExists(t, f, x.c1) != (state != "T2") {
				t.Fatal("start re-created a retired route")
			}
			// W2: the exact restart is never routed again; without owner
			// records to replay it fails closed, and a different command
			// conflicts.
			spec := RestartSpec{OperationID: x.c1, CommandSHA256: x.routes[x.c1].CommandSHA256, PreviousOperationID: x.c, PreviousCommandSHA256: x.routes[x.c].CommandSHA256, DiskOwnerOperationID: x.c, Generation: 2}
			if state == "T2" {
				if err = os.Remove(filepath.Join(f.managers[x.c].p.Workspace, "persistent", x.c1+".stopped.json")); err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(filepath.Join(f.managers[x.c].p.Workspace, "persistent", x.c1+".intent.json")); err != nil {
					t.Fatal(err)
				}
				if _, err = f.RestartProfile(ctx, spec, "isolated_no_nic", nil); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("restart of a retired route without records", err)
				}
				other := spec
				other.CommandSHA256 = strings.Repeat("9", 64)
				if _, err = f.RestartProfile(ctx, other, "isolated_no_nic", nil); !errors.Is(err, ErrProfileConflict) {
					t.Fatal("different restart of a retired route", err)
				}
				if fleetRouteExists(t, f, x.c1) {
					t.Fatal("restart re-created a retired route")
				}
			}
			// R6: an owner with a retired route is aliased, in every state.
			if _, _, _, err = f.retainedPeer(ctx, x.c, x.routes[x.c].CommandSHA256); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("retained peer accepted an owner with a retired route", err)
			}
			// Convergence: the next retirement reaches T2 with no write.
			var writes []string
			durableHook = func(op durableOp) error {
				if !op.Done && op.Kind != "fsync" && op.Kind != "dirfsync" && !(op.Kind == "mkdir" && state != "T0") {
					writes = append(writes, op.Kind+" "+op.Label)
				}
				return nil
			}
			victims := []fleetRouteVictim{}
			for _, id := range []string{x.a1, x.c1} {
				raw, err := os.ReadFile(fleetRetiredRoutePath(f.dir, x.routes[id].Owner, id))
				if err != nil && state != "T0" {
					t.Fatal(err)
				}
				if state == "T0" {
					raw, _ = os.ReadFile(filepath.Join(f.dir, id+".json"))
				}
				victims = append(victims, fleetRouteVictim{Owner: x.routes[id].Owner, OperationID: id, Raw: raw})
			}
			err = retireFleetRoutes(ctx, f.dir, victims)
			durableHook = nil
			if err != nil {
				t.Fatal("convergence", err)
			}
			want := map[string]int{"T0": 8, "T1": 2, "T2": 0}[state]
			if len(writes) != want {
				t.Fatalf("convergence from %s wrote %v", state, writes)
			}
		})
	}
}

// TestRetainedPeerRefusesOnlyARetiredRoute pins R6 alone: an owner whose only
// live route is its own passes the peer guard, and the same owner with a
// retired restart is refused.
func TestRetainedPeerRefusesOnlyARetiredRoute(t *testing.T) {
	x := newFleetRetentionFixture(t)
	f := x.f
	ctx := context.Background()
	// Owner C keeps its route only once C1 is retired; with an empty
	// retired-routes directory it is not aliased.
	if err := os.Remove(filepath.Join(f.dir, x.c1+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(f.dir, x.c, fleetRetiredRouteFamily), 0700); err != nil {
		t.Fatal(err)
	}
	delete(f.managers, x.c)
	_, done, _, err := f.retainedPeer(ctx, x.c, x.routes[x.c].CommandSHA256)
	if err != nil {
		t.Fatal("unaliased owner refused", err)
	}
	done()
	raw, _ := json.Marshal(x.routes[x.c1])
	if err = os.WriteFile(fleetRetiredRoutePath(f.dir, x.c, x.c1), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.retainedPeer(ctx, x.c, x.routes[x.c].CommandSHA256); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("owner with a retired route passed the peer guard", err)
	}
}

// TestFleetRetiredRouteDamageFailsClosed: every state §3.2 forbids is refused
// by the witness reader, and so by a class A writer, which writes nothing.
func TestFleetRetiredRouteDamageFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"bytes-differ-T1", "owner-route-copy", "foreign-owner", "renamed", "mode", "directory-mode", "directory-uid", "not-a-route", "foreign-uid", "runtime-identity", "network-mode"} {
		t.Run(kind, func(t *testing.T) {
			x := newFleetRetentionFixture(t)
			f := x.f
			id, owner := x.a1, x.a
			if kind == "bytes-differ-T1" {
				x.toState(t, "T1", x.a1)
			} else {
				x.toState(t, "T2", x.a1)
			}
			copyPath := fleetRetiredRoutePath(f.dir, owner, id)
			write := func(path string, v any) {
				raw, _ := json.Marshal(v)
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			probe := id
			switch kind {
			case "bytes-differ-T1":
				v := x.routes[id]
				write(copyPath, v)
				raw, _ := os.ReadFile(copyPath)
				if err := os.WriteFile(copyPath, append(raw, ' '), 0600); err != nil {
					t.Fatal(err)
				}
			case "owner-route-copy":
				write(fleetRetiredRoutePath(f.dir, owner, owner), x.routes[owner])
				probe = owner
			case "foreign-owner":
				v := x.routes[id]
				v.Owner = x.c
				write(copyPath, v)
			case "renamed":
				if err := os.Rename(copyPath, fleetRetiredRoutePath(f.dir, owner, x.a2)); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(f.dir, x.a2+".json")); err != nil {
					t.Fatal(err)
				}
				probe = x.a2
			case "mode":
				if err := os.Chmod(copyPath, 0644); err != nil {
					t.Fatal(err)
				}
			case "directory-mode":
				if err := os.Chmod(filepath.Dir(copyPath), 0755); err != nil {
					t.Fatal(err)
				}
			case "directory-uid":
				if err := os.Chown(filepath.Dir(copyPath), 12345, 12345); err != nil {
					t.Fatal(err)
				}
			case "not-a-route":
				if err := os.WriteFile(copyPath, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign-uid":
				if err := os.Chown(copyPath, 12345, 12345); err != nil {
					t.Fatal(err)
				}
			case "runtime-identity":
				// A valid route record whose runtime identity is not the
				// owner route's.
				v := x.routes[id]
				v.RuntimeUID++
				v.RuntimeGID++
				write(copyPath, v)
			case "network-mode":
				v := x.routes[id]
				if v.NetworkMode == "isolated_no_nic" {
					v.NetworkMode = "restricted_ipv4_egress"
				} else {
					v.NetworkMode = "isolated_no_nic"
				}
				write(copyPath, v)
			}
			entries, err := f.entries()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err = f.retiredRoute(entries, owner, probe); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("damaged retired route accepted", err)
			}
			if kind == "owner-route-copy" || kind == "bytes-differ-T1" {
				return
			}
			if _, err = f.StartProfile(ctx, probe, x.routes[id].CommandSHA256, "isolated_no_nic", nil); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("start over a damaged retired route", err)
			}
			if fleetRouteExists(t, f, probe) {
				t.Fatal("start routed over a damaged retired route")
			}
		})
	}
}

// TestRetireFleetRoutesRechecksBytesAtEveryStep: an existing copy that is
// not the victim's bytes is never accepted as a replay, and a live route that
// changes after its copy was linked is never unlinked (§3.1).
func TestRetireFleetRoutesRechecksBytesAtEveryStep(t *testing.T) {
	ctx := context.Background()
	t.Run("existing-copy-differs", func(t *testing.T) {
		x := newFleetRetentionFixture(t)
		f := x.f
		v := x.victims(t, x.a1)
		dir := filepath.Join(f.dir, x.a, fleetRetiredRouteFamily)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		other := append([]byte(nil), v[0].Raw...)
		other[len(other)-2] ^= 1
		copyPath := fleetRetiredRoutePath(f.dir, x.a, x.a1)
		if err := os.WriteFile(copyPath, other, 0600); err != nil {
			t.Fatal(err)
		}
		if err := retireFleetRoutes(ctx, f.dir, v); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("differing copy accepted as a replay", err)
		}
		if !fleetRouteExists(t, f, x.a1) {
			t.Fatal("refused retirement unlinked the live route")
		}
		if raw, err := os.ReadFile(copyPath); err != nil || !bytes.Equal(raw, other) {
			t.Fatal("refused retirement changed the copy", err)
		}
	})
	t.Run("live-route-changes-after-copy", func(t *testing.T) {
		x := newFleetRetentionFixture(t)
		f := x.f
		v := x.victims(t, x.a1)
		live := filepath.Join(f.dir, x.a1+".json")
		changed := append([]byte(nil), v[0].Raw...)
		changed[len(changed)-2] ^= 1
		if durableHook != nil {
			t.Fatal("hook installed")
		}
		durableHook = func(op durableOp) error {
			if op.Done && op.Kind == "dirfsync" && op.Label == "fleet-route-retire:"+x.a+"/"+fleetRetiredRouteFamily {
				return os.WriteFile(live, changed, 0600)
			}
			return nil
		}
		err := retireFleetRoutes(ctx, f.dir, v)
		durableHook = nil
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("changed live route unlinked", err)
		}
		if raw, err := os.ReadFile(live); err != nil || !bytes.Equal(raw, changed) {
			t.Fatal("changed live route removed", err)
		}
	})
}

// TestRetireFleetRoutesRefusesChangedOrInvalidVictims: the steps copy only the
// bytes a victim was selected with, never an owner route, and never twice
// with different bytes.
func TestRetireFleetRoutesRefusesChangedOrInvalidVictims(t *testing.T) {
	ctx := context.Background()
	x := newFleetRetentionFixture(t)
	f := x.f
	owner := x.victims(t, x.a)[0]
	owner.Owner = x.a
	if err := retireFleetRoutes(ctx, f.dir, []fleetRouteVictim{owner}); !errors.Is(err, ErrInvalid) {
		t.Fatal("owner route retired", err)
	}
	v := x.victims(t, x.a1)
	changed := v[0]
	changed.Raw = append([]byte(nil), changed.Raw...)
	changed.Raw[len(changed.Raw)-2] ^= 1
	if err := retireFleetRoutes(ctx, f.dir, []fleetRouteVictim{changed}); err == nil {
		t.Fatal("changed victim retired")
	}
	if !fleetRouteExists(t, f, x.a1) {
		t.Fatal("refused retirement unlinked the live route")
	}
	if _, err := os.Lstat(fleetRetiredRoutePath(f.dir, x.a, x.a1)); !os.IsNotExist(err) {
		t.Fatal("refused retirement left a copy", err)
	}
	if err := retireFleetRoutes(ctx, f.dir, append(v, v...)); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate victim accepted", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := retireFleetRoutes(canceled, f.dir, v); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled retirement ran", err)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, x.a, fleetRetiredRouteFamily)); !os.IsNotExist(err) {
		t.Fatal("canceled retirement wrote", err)
	}
	// A victim whose live route vanished without a copy (not a T2 replay)
	// is never resurrected as a retired copy, with or without the
	// directory, and the other victims are left untouched.
	gone := x.victims(t, x.a2)
	both := append(append([]fleetRouteVictim(nil), v...), gone...)
	if err := os.Remove(filepath.Join(f.dir, x.a2+".json")); err != nil {
		t.Fatal(err)
	}
	for _, withDir := range []bool{false, true} {
		if withDir {
			if err := os.Mkdir(filepath.Join(f.dir, x.a, fleetRetiredRouteFamily), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := retireFleetRoutes(ctx, f.dir, both); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("vanished route retired", withDir, err)
		}
		if _, err := os.Lstat(fleetRetiredRoutePath(f.dir, x.a, x.a2)); !os.IsNotExist(err) {
			t.Fatal("vanished route resurrected as a copy", err)
		}
		if _, err := os.Lstat(fleetRetiredRoutePath(f.dir, x.a, x.a1)); !os.IsNotExist(err) {
			t.Fatal("refused retirement copied another victim", err)
		}
		if !fleetRouteExists(t, f, x.a1) {
			t.Fatal("refused retirement unlinked another victim")
		}
	}
}

// TestRetireFleetRoutesCopiesExactBytes: the copy is the live route's bytes,
// not a re-encoding, and is a new single-link 0600 inode.
func TestRetireFleetRoutesCopiesExactBytes(t *testing.T) {
	x := newFleetRetentionFixture(t)
	f := x.f
	live := filepath.Join(f.dir, x.a1+".json")
	raw, _ := os.ReadFile(live)
	padded := append(append([]byte(nil), raw...), '\n')
	if err := os.WriteFile(live, padded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := retireFleetRoutes(context.Background(), f.dir, []fleetRouteVictim{{Owner: x.a, OperationID: x.a1, Raw: padded}}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(fleetRetiredRoutePath(f.dir, x.a, x.a1))
	if err != nil || string(got) != string(padded) {
		t.Fatal("copy is not the exact live bytes", err)
	}
	var st unix.Stat_t
	if err = unix.Lstat(fleetRetiredRoutePath(f.dir, x.a, x.a1), &st); err != nil || st.Mode&07777 != 0600 || st.Nlink != 1 {
		t.Fatal("copy identity", st.Mode, st.Nlink, err)
	}
	if err = unix.Lstat(filepath.Join(f.dir, x.a, fleetRetiredRouteFamily), &st); err != nil || st.Mode&07777 != 0700 {
		t.Fatal("retired-routes directory mode", st.Mode, err)
	}
}

// TestRootHistoryBudgetRefusesNewLaunches: once the root holds the budget's
// entries a new start is refused with the typed capacity refusal, before
// any route is written; a replay of an existing route is never refused.
func TestRootHistoryBudgetRefusesNewLaunches(t *testing.T) {
	f := fleetTestFixture(t)
	// Room for the new owner, so only the budget can refuse.
	f.limits.VCPUs, f.limits.MemoryMiB, f.limits.DiskMiB = 16, 1<<20, 1<<30
	// The host capacity check needs XFS; a lane hook replaces it, as in
	// qualification_lane_test.go. done is set so no lane cleanup runs.
	f.qualification = &qualificationLane{profile: f.p, capacity: func(string, int64, int64) error { return nil }, residue: func(context.Context, Profile) error { return nil }, done: make(chan struct{})}
	ctx := context.Background()
	if err := f.rootHistoryAdmission(); err != nil {
		t.Fatal("empty root refused", err)
	}
	replay := fleetTestRoute(t, f, strings.Repeat("8", 32), strings.Repeat("8", 32))
	fleetTestTerminal(t, f.managers[replay.Owner], replay, true)
	// The budget is 90% of the inventory's 16,384-entry bound
	// (docs/fleet-route-retention.md §8 item 4).
	if rootHistoryBudget != 14745 {
		t.Fatal("root history budget", rootHistoryBudget)
	}
	base, err := rootHistoryEntries(f.p.Workspace, MaxRebootGraphNodes)
	if err != nil || base < 1 || base >= rootHistoryBudget-1 {
		t.Fatal("base history count", base, err)
	}
	// One entry short of the budget (the filler directory is one entry):
	// still admitted. The next entry reaches it.
	filler := filepath.Join(f.p.Workspace, "history-filler")
	if err = os.Mkdir(filler, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < rootHistoryBudget-base-2; i++ {
		if err = os.WriteFile(filepath.Join(filler, fmt.Sprintf("%05d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := rootHistoryEntries(f.p.Workspace, MaxRebootGraphNodes)
	if err != nil || n != rootHistoryBudget-1 {
		t.Fatal("history count below the budget", n, err)
	}
	if err = f.rootHistoryAdmission(); err != nil {
		t.Fatal("root one entry under the budget refused", err)
	}
	if err = os.WriteFile(filepath.Join(filler, "last"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if n, err = rootHistoryEntries(f.p.Workspace, MaxRebootGraphNodes); err != nil || n != rootHistoryBudget {
		t.Fatal("history count at the budget", n, err)
	}
	id := strings.Repeat("7", 32)
	_, err = f.StartProfile(ctx, id, strings.Repeat("a", 64), "isolated_no_nic", nil)
	if !errors.Is(err, ErrRootHistoryBudget) || !errors.Is(err, ErrBusy) {
		t.Fatal("start past the root history budget", err)
	}
	if fleetRouteExists(t, f, id) {
		t.Fatal("refused start wrote a route")
	}
	// A replay of an existing route is not a new launch: at the budget it
	// still returns the owner's record.
	if got, err := f.StartProfile(ctx, replay.OperationID, replay.CommandSHA256, replay.NetworkMode, replay.RuntimeProfile); err != nil || got.State != "stopped" {
		t.Fatal("replay refused at the root history budget", got.State, err)
	}
	occupancy, err := f.FleetRouteOccupancy()
	if err != nil || occupancy.BudgetRefusals != 1 || occupancy.RootEntries < rootHistoryBudget || occupancy.RootBudget != rootHistoryBudget {
		t.Fatalf("occupancy %+v %v", occupancy, err)
	}
	if err = os.RemoveAll(filler); err != nil {
		t.Fatal(err)
	}
	if err = f.rootHistoryAdmission(); err != nil {
		t.Fatal("root under budget refused", err)
	}
	// An unreadable root fails closed: it is never an empty one.
	workspace := f.p.Workspace
	f.p.Workspace = filepath.Join(t.TempDir(), "missing")
	err = f.rootHistoryAdmission()
	f.p.Workspace = workspace
	if err == nil {
		t.Fatal("unreadable root admitted")
	}
}

func TestFleetRouteOccupancyCountsRetiredRoutes(t *testing.T) {
	x := newFleetRetentionFixture(t)
	x.toState(t, "T2", x.a1, x.a2, x.c1)
	o, err := x.f.FleetRouteOccupancy()
	if err != nil {
		t.Fatal(err)
	}
	if o.Version != 1 || o.LiveRoutes != 2 || o.Owners != 2 || o.RetiredRoutes != 3 || o.FleetEntries != 4 || o.RootEntries == 0 {
		t.Fatalf("occupancy %+v", o)
	}
}

// Matrix rows: power loss, I/O errors and process death at every durable
// operation of retireFleetRoutes (durable_transfer_*_linux_test.go). Every
// state is one the readers accept (TestFleetRouteRetirementMidpointReaders),
// so a replay must converge to T2: a replay that refuses is a violation.

type fleetRouteRetireCrashInput struct {
	Directory string             `json:"directory"`
	Victims   []fleetRouteVictim `json:"victims"`
}

func hjFleetRouteRetire(t *testing.T) (*hjFixture, fleetRouteRetireCrashInput) {
	t.Helper()
	x := newFleetRetentionFixture(t)
	f := x.f
	// Owner C already has an empty retired-routes directory.
	if err := os.Mkdir(filepath.Join(f.dir, x.c, fleetRetiredRouteFamily), 0700); err != nil {
		t.Fatal(err)
	}
	ids := []string{x.a1, x.a2, x.c1}
	victims := x.victims(t, ids...)
	in := fleetRouteRetireCrashInput{Directory: f.dir, Victims: victims}
	keep := []string{x.a, x.c}
	var payload, intents []string
	for _, v := range victims {
		payload = append(payload, filepath.Join(f.dir, v.OperationID+".json"))
		intents = append(intents, fleetRetiredRoutePath(f.dir, v.Owner, v.OperationID))
	}
	sum := sha256.Sum256([]byte(strings.Join(ids, ",")))
	digest := hex.EncodeToString(sum[:])
	retired := func(list func(string) []string) string {
		live := map[string]bool{}
		for _, name := range list(f.dir) {
			live[name] = true
		}
		for _, id := range keep {
			if !live[id+".json"] {
				return "owner route " + id + " gone"
			}
			for _, name := range list(filepath.Join(f.dir, id, fleetRetiredRouteFamily)) {
				if name == id+".json" {
					return "owner route copied"
				}
			}
		}
		for _, v := range victims {
			copied := false
			for _, name := range list(filepath.Join(f.dir, v.Owner, fleetRetiredRouteFamily)) {
				copied = copied || name == v.OperationID+".json"
			}
			if !live[v.OperationID+".json"] && !copied {
				return "route " + v.OperationID + " lost: neither live nor retired"
			}
		}
		return ""
	}
	ctx := context.Background()
	readers := func() error {
		entries, err := f.entries()
		if err != nil {
			return err
		}
		for _, v := range victims {
			if _, _, _, err = f.retiredRoute(entries, v.Owner, v.OperationID); err != nil {
				return err
			}
		}
		return nil
	}
	fx := &hjFixture{
		roots:   []string{f.dir},
		payload: payload,
		intents: intents,
		attempt: func(bool) (string, error) {
			if err := retireFleetRoutes(ctx, f.dir, victims); err != nil {
				return "", err
			}
			if err := readers(); err != nil {
				return "", err
			}
			return digest, nil
		},
		lookup: func() (string, bool, error) {
			for _, dir := range []string{f.dir, filepath.Join(f.dir, x.a, fleetRetiredRouteFamily), filepath.Join(f.dir, x.c, fleetRetiredRouteFamily)} {
				if err := syncDir(dir); err != nil {
					if os.IsNotExist(err) {
						return "", false, nil
					}
					return "", false, err
				}
			}
			if err := readers(); err != nil {
				return "", false, err
			}
			for _, v := range victims {
				if fleetRouteExists(t, f, v.OperationID) {
					return "", false, nil
				}
				if _, err := os.Lstat(fleetRetiredRoutePath(f.dir, v.Owner, v.OperationID)); err != nil {
					return "", false, nil
				}
			}
			return digest, true, nil
		},
		refused: func(error) bool { return false },
		state:   retired,
	}
	return fx, in
}

func TestFleetRouteRetireCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_FLEET_ROUTE_RETIRE_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in fleetRouteRetireCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	armJournalDeath(t)
	err = retireFleetRoutes(context.Background(), in.Directory, in.Victims)
	t.Fatalf("crash boundary not reached: %v", err)
}

// TestFleetRouteRetireReportsEveryOperation pins the exact seam sequence of a
// first retirement: the order the matrices depend on.
func TestFleetRouteRetireReportsEveryOperation(t *testing.T) {
	x := newFleetRetentionFixture(t)
	var ops []string
	durableHook = func(op durableOp) error {
		if !op.Done {
			ops = append(ops, op.Kind+" "+op.Label)
		}
		return nil
	}
	err := retireFleetRoutes(context.Background(), x.f.dir, x.victims(t, x.a1, x.c1))
	durableHook = nil
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"mkdir fleet-route-retire:" + x.a + "/retired-routes", "dirfsync fleet-route-retire:" + x.a,
		"write fleet-route-retire:" + x.a1 + ".json", "fsync fleet-route-retire:" + x.a1 + ".json", "link fleet-route-retire:" + x.a1 + ".json",
		"dirfsync fleet-route-retire:" + x.a + "/retired-routes",
		"mkdir fleet-route-retire:" + x.c + "/retired-routes", "dirfsync fleet-route-retire:" + x.c,
		"write fleet-route-retire:" + x.c1 + ".json", "fsync fleet-route-retire:" + x.c1 + ".json", "link fleet-route-retire:" + x.c1 + ".json",
		"dirfsync fleet-route-retire:" + x.c + "/retired-routes",
		"unlink fleet-route-retire:" + x.a1 + ".json", "unlink fleet-route-retire:" + x.c1 + ".json",
		"dirfsync fleet-route-retire:fleet",
	}
	if strings.Join(ops, "\n") != strings.Join(want, "\n") {
		t.Fatalf("seam sequence\n%s\nwant\n%s", strings.Join(ops, "\n"), strings.Join(want, "\n"))
	}
}

// TestCheckpointPrelaunchRetiredAliasBindsLikeLive pins R5: a retired warm
// alias of the resume operation binds the prelaunch check exactly as a live
// alias does, so a copy that is not this command's alias is a conflict.
func TestCheckpointPrelaunchRetiredAliasBindsLikeLive(t *testing.T) {
	ctx := context.Background()
	x := newFleetRetentionFixture(t)
	f := x.f
	resume := strings.Repeat("7", 32)
	var c ResumeCommand
	c.Manifest.Source.StartOperationID = x.a
	c.Manifest.Source.StartCommandSHA256 = x.routes[x.a].CommandSHA256
	c.Manifest.Source.DiskOwnerOperationID = x.a
	c.Identity.OperationID = resume
	// Without any alias the check passes the witness.
	if _, done, _, err := f.checkpointPrelaunchManager(ctx, c); errors.Is(err, ErrProfileConflict) {
		t.Fatal("prelaunch without an alias conflicted", err)
	} else if done != nil {
		done()
	}
	alias := x.routes[x.a]
	alias.OperationID = resume
	alias.CommandSHA256 = strings.Repeat("9", 64)
	if c.SHA256() == alias.CommandSHA256 {
		t.Fatal("fixture alias is the command's own")
	}
	raw, err := json.Marshal(alias)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(f.dir, x.a, fleetRetiredRouteFamily), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(fleetRetiredRoutePath(f.dir, x.a, resume), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, done, _, err := f.checkpointPrelaunchManager(ctx, c); !errors.Is(err, ErrProfileConflict) {
		if done != nil {
			done()
		}
		t.Fatal("retired alias of another command accepted", err)
	}
	if fleetRouteExists(t, f, resume) {
		t.Fatal("prelaunch routed a retired alias")
	}
}

// TestRetiredRestrictedRouteWithPoolRecordsRefuses pins K8 in the inventory:
// a retired restricted route is accepted only once the shared pool holds no
// record of it; an isolated route has no pool records to check.
func TestRetiredRestrictedRouteWithPoolRecordsRefuses(t *testing.T) {
	owner, id, base := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	for _, tc := range []struct {
		mode string
		pool bool
		ok   bool
	}{{"restricted_ipv4_egress", false, true}, {"restricted_ipv4_egress", true, false}, {"isolated_no_nic", true, true}} {
		route := fleetEntry{Version: 1, Owner: owner, OperationID: id, CommandSHA256: strings.Repeat("d", 64), ProfileSHA256: base, RuntimeUID: 200000, RuntimeGID: 300000, NetworkMode: tc.mode}
		raw, err := json.Marshal(route)
		if err != nil {
			t.Fatal(err)
		}
		name := "fleet/" + owner + "/" + fleetRetiredRouteFamily + "/" + id + ".json"
		s := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{name: {node: RecoveryGraphNode{Path: name, Mode: 0600}, raw: raw}}}
		if tc.pool {
			pool := "persistent-network/" + id + ".active.json"
			s.files[pool] = &recoveryInventoryFile{node: RecoveryGraphNode{Path: pool, Mode: 0600}, raw: []byte("{}")}
		}
		routes := map[string]RecoveryFleetRoute{}
		err = s.consumeRetiredRoutes(map[string]RecoveryOwnerClaim{owner: {OwnerOperationID: owner}}, base, routes)
		if (err == nil) != tc.ok {
			t.Fatalf("%s pool=%v: %v", tc.mode, tc.pool, err)
		}
		if tc.ok && (s.routePath(id) != name || routes[id].OperationID != id) {
			t.Fatal("retired route is not the Route node", s.routePath(id))
		}
	}
}
