//go:build linux

package hostruntime

// SEC-90 slice 5g: the fleet's accounting (the admission, the usage and the
// runtime lock's release) acts below the fleet directory its operation holds,
// and a new owner manager's profile check of its workspace is made on
// descriptors below that directory. Each operation is checked with the
// opened fleet directory moved away inside the call (fleetOpenedHook, and the
// durable hook inside the manager build), its checks against its path forms
// (sec90_slice5g_path_forms_linux_test.go) and the directories planted inside
// its mkdir, its durable trace against its path form's, with a descriptor
// count with the garbage collector off, and by source guards.

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// sec90AccountingOwner is the second owner of the slice's fixtures
// (plantOtherRoute's): its manager is not built, so the accounting builds it.
var sec90AccountingOwner = strings.Repeat("c", 32)

// plantAccountingOwner plants the second owner's route and, when workspace
// is set, its workspace (mode 0700), with its manager not built, and widens
// the fleet's budgets so a third owner fits.
func (x *sec90Fleet) plantAccountingOwner(t *testing.T, workspace bool) {
	t.Helper()
	x.plantOtherRoute(t)
	if workspace {
		if err := os.Mkdir(filepath.Join(x.fleet, sec90AccountingOwner), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	delete(x.f.managers, sec90AccountingOwner)
	x.f.limits.VCPUs = 16 // the most FleetLimits.Valid accepts
	x.f.limits.MemoryMiB *= 8
	x.f.limits.DiskMiB *= 8
}

// forgetAccountingOwner removes the manager the accounting built for the
// second owner, so the next call builds it again.
func (x *sec90Fleet) forgetAccountingOwner() { delete(x.f.managers, sec90AccountingOwner) }

// release is the product's releaseIdle or the base's, answering whether it
// built the second owner's manager.
func (x *sec90Fleet) release() error {
	if x.path {
		x.f.sec90PathReleaseIdle()
	} else {
		x.f.releaseIdle()
	}
	if x.f.managers[sec90AccountingOwner] == nil {
		return errors.New("the release built no manager")
	}
	return nil
}

// sec90AccountingOp is one of the operations that end with the fleet's
// accounting, on a fresh fixture whose second owner's manager the
// accounting builds.
type sec90AccountingOp struct {
	name string
	// fails is set when the answer is the manager's refusal of the
	// fixture's profile (startNew, restartNew).
	fails bool
	// moveAnswer is unset when the operation's answer with its fleet
	// directory moved away is not checked: after its admission and its
	// route, Begin reads the owner's records by path (slice 5e's other
	// families), which the copy at the path does not hold.
	moveAnswer bool
	// build returns the fixture, the operation and the label of the
	// durable operation after the admission at which the fixture's
	// qualification lane is dropped, so the deferred release runs
	// (releaseIdleAt); "*" drops it before the call, "" never.
	build func(t *testing.T, path bool) (x *sec90Fleet, run func() error, release string)
}

func sec90AccountingOps() []sec90AccountingOp {
	newRoute := "exclusive:" + sec90FleetNewOwner + ".json"
	return []sec90AccountingOp{
		// A new owner's start: the admission builds the second owner's
		// manager; the start's route is the last write before the release.
		{"start-new", true, true, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetRestored, path)
			x.plantAccountingOwner(t, true)
			return x, x.startNew, newRoute
		}},
		{"restart-new", true, true, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetRestored, path)
			x.plantAccountingOwner(t, true)
			return x, x.restartNew, newRoute
		}},
		// A new restore: the admission, then the restore's route.
		{"restore", false, true, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetNone, path)
			x.plantAccountingOwner(t, true)
			return x, x.restore, "exclusive:" + x.id() + ".json"
		}},
		// A prepared restore's replay: its admission, then its launch, where
		// the fixture's lane is dropped so the deferred release runs.
		{"restore-replay", false, true, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetRestored, path)
			delete(x.f.managers, x.id())
			x.plantAccountingOwner(t, true)
			start := func(m *PersistentManager) (PersistentStatus, error) {
				x.f.qualification = nil
				return x.start(m)
			}
			return x, func() error {
				var err error
				if path {
					_, err = x.f.sec90PathRestoreSnapshot(context.Background(), x.s, start)
				} else {
					_, err = x.f.restoreSnapshot(context.Background(), x.s, start)
				}
				return err
			}, "launch"
		}},
		// A new import's Begin: its admission, then its route alias; the
		// fixture's lane is dropped once the route is published ("route-only").
		// The rest of Begin refuses the fixture's profile or not alike in the
		// product and its path form.
		{"import-begin", false, false, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetNone, path)
			x.plantAccountingOwner(t, true)
			if err := os.Mkdir(filepath.Join(x.net, publicationAbortsName), 0o700); err != nil {
				t.Fatal(err)
			}
			boundary := func(point string) error {
				if point == "route-only" {
					x.f.qualification = nil
				}
				return nil
			}
			return x, func() error {
				var err error
				if path {
					_, err = x.f.sec90PathBeginPublicationRestore(context.Background(), x.r.spec, boundary)
				} else {
					_, err = x.f.beginPublicationRestore(context.Background(), x.r.spec, boundary)
				}
				return err
			}, "boundary"
		}},
		// The release of an operation that holds no fleet directory.
		{"release-idle", false, true, func(t *testing.T, path bool) (*sec90Fleet, func() error, string) {
			x := newSEC90Fleet(t, sec90FleetRestored, path)
			x.plantAccountingOwner(t, true)
			return x, x.release, "*"
		}},
	}
}

// sec90FleetRouteFile reports whether target is the fleet directory fleet
// or one of its route records.
func sec90FleetRouteFile(fleet, target string) bool {
	if target == fleet {
		return true
	}
	name := filepath.Base(target)
	return filepath.Dir(target) == fleet && len(name) == 37 && operationPattern.MatchString(name[:32]) && name[32:] == ".json"
}

// sec90AccountingHook installs the durable hook of an accounting operation:
// it drops the fixture's qualification lane at the label release (so the
// deferred release runs), and after moved is set it reports every barrier
// made on the directory at fleet or on a route record in it (bad) and counts
// the release's route reads on the directory at held (reads).
func sec90AccountingHook(x *sec90Fleet, fleet, held, release string, moved *atomic.Bool, mu *sync.Mutex, bad *[]string, reads *atomic.Int64) {
	var released atomic.Bool
	if release == "*" {
		x.f.qualification = nil
		released.Store(true)
	}
	durableHook = func(op durableOp) error {
		if !op.Done && release != "" && op.Kind == "create" && op.Label == release {
			x.f.qualification = nil
			released.Store(true)
		}
		if !op.Done || op.FD < 0 || !moved.Load() {
			return nil
		}
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
		if err != nil {
			return nil
		}
		if sec90FleetRouteFile(fleet, target) {
			mu.Lock()
			*bad = append(*bad, op.Kind+" "+op.Label+" on "+target)
			mu.Unlock()
		}
		if (released.Load() || x.f.qualification == nil) && op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") && sec90FleetRouteFile(held, target) {
			reads.Add(1)
		}
		return nil
	}
}

// SEC-90 slice 5g: the accounting acts below the fleet directory its
// operation opened. The fleet directory is moved away right after the
// operation opened it and a copy takes its path: the accounting builds the
// second owner's manager (its workspace's mkdir and the fleet directory's
// barrier) and the release reads the routes below the moved directory, and
// makes no barrier on the copy's directory or routes. The owner workspaces'
// own records are read by path, as before (their families are not this
// slice's), and the copy holds them too.
func TestSEC90Slice5gAccountsBelowOpenedFleet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90AccountingOps() {
		t.Run(op.name, func(t *testing.T) {
			x, run, release := op.build(t, false)
			var copied map[string]string
			var hooked atomic.Bool
			moved := sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) {
				sec90CopyTree(t, moved, x.fleet)
				copied = sec90Tree(t, x.fleet)
				hooked.Store(true)
			})
			var mu sync.Mutex
			var bad []string
			var reads atomic.Int64
			sec90AccountingHook(x, x.fleet, moved, release, &hooked, &mu, &bad, &reads)
			err := run()
			durableHook = nil
			fleetOpenedHook, publicationJournalOpenedHook = nil, nil
			if !hooked.Load() {
				t.Fatal("the operation did not open the fleet directory")
			}
			if op.moveAnswer && (err != nil) != op.fails {
				t.Fatalf("operation: %v", err)
			}
			if len(bad) != 0 {
				t.Errorf("barriers on the fleet directory at the path: %v", bad)
			}
			if got := sec90Tree(t, x.fleet); !maps.Equal(got, copied) {
				t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
			}
			if x.f.managers[sec90AccountingOwner] == nil {
				t.Error("the accounting did not build the second owner's manager")
			}
			if release != "" && reads.Load() == 0 {
				t.Error("the release read no route below the opened fleet directory")
			}
		})
	}
	// The import's abort (slice 5e's fixture, which has no qualification
	// lane): its closing release reads the routes below the fleet directory
	// the abort opened.
	t.Run("import-abort", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "abort").build(t, false)
		var hooked atomic.Bool
		moved := sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) {
			sec90CopyTree(t, moved, x.fleet)
			hooked.Store(true)
		})
		var mu sync.Mutex
		var bad []string
		var reads atomic.Int64
		durableHook = func(op durableOp) error {
			if !op.Done || op.FD < 0 || !hooked.Load() {
				return nil
			}
			target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
			if err != nil {
				return nil
			}
			if sec90FleetRouteFile(x.fleet, target) {
				mu.Lock()
				bad = append(bad, op.Kind+" "+op.Label+" on "+target)
				mu.Unlock()
			}
			if op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") && sec90FleetRouteFile(moved, target) {
				reads.Add(1)
			}
			return nil
		}
		err := run()
		durableHook = nil
		fleetOpenedHook, publicationJournalOpenedHook = nil, nil
		if err != nil || !hooked.Load() {
			t.Fatalf("abort: %v (opened %v)", err, hooked.Load())
		}
		if len(bad) != 0 {
			t.Errorf("barriers on the fleet directory at the path: %v", bad)
		}
		if reads.Load() == 0 {
			t.Error("the abort read no route below the opened fleet directory")
		}
	})
	// The import's Start (slice 5e's fixture, which has no qualification
	// lane, with a second owner whose manager is not built): its admission
	// builds that manager and its deferred release reads the routes below the
	// fleet directory the Start opened. Its answer is not checked: its
	// admission's host capacity check needs a writable XFS workspace.
	t.Run("import-start", func(t *testing.T) {
		x := newSEC90Import(t, sec90ImportSealed, false)
		x.f.ctx = context.Background()
		v := x.route()
		v.Owner, v.OperationID, v.CommandSHA256, v.RestoreManifestSHA256 = sec90AccountingOwner, sec90AccountingOwner, strings.Repeat("b", 64), ""
		v.RuntimeUID, v.RuntimeGID = 65537, 65537
		inventoryJSON(t, x.net, filepath.Join("fleet", sec90AccountingOwner+".json"), v)
		if err := os.Mkdir(filepath.Join(x.fleet, sec90AccountingOwner), 0o700); err != nil {
			t.Fatal(err)
		}
		delete(x.f.managers, sec90AccountingOwner)
		fleetManagerHook = sec90FleetManager
		t.Cleanup(func() { fleetManagerHook = nil })
		var hooked atomic.Bool
		moved := sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) {
			sec90CopyTree(t, moved, x.fleet)
			hooked.Store(true)
		})
		var mu sync.Mutex
		var bad []string
		var reads atomic.Int64
		durableHook = func(op durableOp) error {
			if !op.Done || op.FD < 0 || !hooked.Load() {
				return nil
			}
			target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
			if err != nil {
				return nil
			}
			if sec90FleetRouteFile(x.fleet, target) {
				mu.Lock()
				bad = append(bad, op.Kind+" "+op.Label+" on "+target)
				mu.Unlock()
			}
			if op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") && sec90FleetRouteFile(moved, target) {
				reads.Add(1)
			}
			return nil
		}
		_, err := x.f.StartPublicationRestore(context.Background(), x.s)
		durableHook = nil
		fleetOpenedHook, publicationJournalOpenedHook = nil, nil
		if !hooked.Load() {
			t.Fatalf("the start did not open the fleet directory: %v", err)
		}
		if len(bad) != 0 {
			t.Errorf("barriers on the fleet directory at the path: %v", bad)
		}
		if x.f.managers[sec90AccountingOwner] == nil {
			t.Errorf("the admission did not build the second owner's manager: %v", err)
		}
		// The two routes are read three times below the start's pin: for
		// the owner's manager, for the admission, and by the release.
		if reads.Load() < 6 {
			t.Errorf("%d route reads below the opened fleet directory: %v", reads.Load(), err)
		}
	})
	// The second owner's workspace is created by the accounting below the
	// fleet directory the operation opened, never at the path.
	t.Run("start-new/new-workspace", func(t *testing.T) {
		x := newSEC90Fleet(t, sec90FleetRestored, false)
		x.plantAccountingOwner(t, false)
		moved := sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) { sec90CopyTree(t, moved, x.fleet) })
		err := x.startNew()
		fleetOpenedHook, publicationJournalOpenedHook = nil, nil
		if err == nil {
			t.Fatal("the fixture's start was not refused")
		}
		if st, err := os.Lstat(filepath.Join(moved, sec90AccountingOwner)); err != nil || !st.IsDir() {
			t.Errorf("the second owner's workspace was not created in the moved fleet directory: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(x.fleet, sec90AccountingOwner)); !os.IsNotExist(err) {
			t.Errorf("the second owner's workspace was created at the path: %v", err)
		}
	})
}

// sec90OnManagerBuild moves the fleet directory away inside a new owner
// manager's build, right after its workspace's mkdir and the fleet
// directory's barrier (before the profile check), and lets prepare change
// the moved tree and make a copy at the path. It returns the moved path.
func sec90OnManagerBuild(t *testing.T, x *sec90Fleet, prepare func(moved string)) (string, *atomic.Bool) {
	t.Helper()
	moved := x.fleet + "-built"
	var made, hooked atomic.Bool
	durableHook = func(op durableOp) error {
		if op.Done && op.Kind == "mkdir" && op.Label == "owner-workspace" {
			made.Store(true)
		}
		if op.Done && op.Kind == "dirfsync" && op.Label == "dir:fleet" && made.Load() && !hooked.Load() {
			hooked.Store(true)
			if err := os.Rename(x.fleet, moved); err != nil {
				t.Error(err)
				return nil
			}
			prepare(moved)
		}
		return nil
	}
	t.Cleanup(func() { durableHook = nil })
	return moved, &hooked
}

// SEC-90 slice 5g: the manager's profile check of the owner workspace is
// made below the fleet directory that created it. The fleet directory is
// moved away inside the manager's build, after the workspace's mkdir and
// before the check, and a copy takes its path: the answer is the moved
// tree's (the copy's workspace or fleet directory refused, or the moved one
// refused), with the fixture's manager hook and with the product's manager
// build (whose later artifact checks refuse the fixture's profile: the check
// must be passed or refused before them).
func TestSEC90Slice5gOwnerWorkspaceCheckedBelowFleet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	type phase struct {
		name string
		// genuine and copy change the moved tree and the copy.
		genuine, copy func(t *testing.T, fleet, ws string)
		// want checks the answer.
		want func(err error) bool
	}
	chmod := func(rel string, mode os.FileMode) func(t *testing.T, fleet, ws string) {
		return func(t *testing.T, fleet, ws string) {
			p := ws
			if rel == "fleet" {
				p = fleet
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Error(err)
			}
		}
	}
	chown := func(t *testing.T, fleet, ws string) {
		if err := os.Chown(ws, 1000, 1000); err != nil {
			t.Error(err)
		}
	}
	// past is an answer given after the check: the fixture's manager hook
	// accepts, and the product's build refuses the fixture's artifacts
	// (which do not exist on the host).
	past := func(err error) bool {
		return err == nil || strings.Contains(err.Error(), "/images/fixture")
	}
	mode := func(err error) bool { return errors.Is(err, errWorkspaceMode) }
	untrusted := func(err error) bool { return errors.Is(err, errUntrustedNamespace) }
	phases := []phase{
		{"copy-workspace-0750", nil, chmod("ws", 0o750), past},
		{"copy-workspace-0770", nil, chmod("ws", 0o770), past},
		{"copy-workspace-foreign", nil, chown, past},
		{"copy-fleet-0720", nil, chmod("fleet", 0o720), past},
		{"moved-workspace-0750", chmod("ws", 0o750), nil, mode},
		{"moved-workspace-0770", chmod("ws", 0o770), nil, untrusted},
		{"moved-workspace-foreign", chown, nil, untrusted},
		{"moved-fleet-0720", chmod("fleet", 0o720), nil, untrusted},
	}
	for _, product := range []bool{false, true} {
		for _, p := range phases {
			t.Run(fmt.Sprintf("product-build-%v/%s", product, p.name), func(t *testing.T) {
				x := newSEC90Fleet(t, sec90FleetRouted, false)
				if product {
					fleetManagerHook = nil
				}
				_, hooked := sec90OnManagerBuild(t, x, func(moved string) {
					if p.genuine != nil {
						p.genuine(t, moved, filepath.Join(moved, x.id()))
					}
					sec90CopyTree(t, moved, x.fleet)
					for _, d := range []string{x.fleet, filepath.Join(x.fleet, x.id())} {
						if err := os.Chmod(d, 0o700); err != nil {
							t.Error(err)
						}
						if err := os.Chown(d, 0, 0); err != nil {
							t.Error(err)
						}
					}
					if p.copy != nil {
						p.copy(t, x.fleet, filepath.Join(x.fleet, x.id()))
					}
				})
				m, _, err := x.f.lookup(x.id())
				durableHook = nil
				if m != nil && product {
					m.cancel()
				}
				if !hooked.Load() {
					t.Fatal("the lookup did not build the manager")
				}
				if !p.want(err) {
					t.Fatalf("answer %v (%s)", err, sec90Kind(err))
				}
				if !product && p.want(nil) != (err == nil) {
					t.Fatalf("answer %v", err)
				}
			})
		}
	}
}

// SEC-90 slice 5g: the manager build uses the check it is given at
// validateProfile's point: newPersistentManagerWith makes the given check
// once, after the profile's own fields are checked and before its artifacts.
func TestSEC90Slice5gManagerBuildMakesTheGivenCheck(t *testing.T) {
	x := newSEC90Fleet(t, sec90FleetRestored, false)
	sentinel := errors.New("the given check")
	calls := 0
	_, err := newPersistentManagerWith(context.Background(), x.r.mp, func(p Profile) error {
		calls++
		if p.Workspace != x.r.mp.Workspace {
			t.Errorf("checked %s", p.Workspace)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("answer %v after %d calls of the given check", err, calls)
	}
	// The path form is validateProfile's: the same answer as before.
	calls = 0
	_, err = newPersistentManagerWith(context.Background(), x.r.mp, func(p Profile) error { calls++; return nil })
	want := validateProfile(context.Background(), x.r.mp)
	if calls != 1 || err == nil || want == nil || err.Error() != want.Error() {
		t.Fatalf("answer %v after %d calls, validateProfile %v", err, calls, want)
	}
	// The check is made where validateProfile made it: after the profile's
	// own fields (an invalid network mode is refused first).
	calls = 0
	bad := x.r.mp
	bad.PersistentNetworkMode = "bridged"
	if _, err = newPersistentManagerWith(context.Background(), bad, func(Profile) error { calls++; return sentinel }); !errors.Is(err, ErrInvalid) || calls != 0 {
		t.Fatalf("an invalid profile: %v after %d calls of the check", err, calls)
	}
	// The fixture's manager hook keeps the check.
	fleetManagerHook = func(context.Context, Profile) (*PersistentManager, error) {
		t.Error("the hook ran after a refused check")
		return nil, nil
	}
	if _, err = newFleetManager(context.Background(), x.r.mp, func(Profile) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("hooked build: %v", err)
	}
}

// SEC-90 slice 5g: the owner workspace's check gives its path form's answer
// (profileWorkspace) for every mode and owner, and leaves the same tree. The
// workspace is planted inside the build's mkdir (an existing one is
// accepted, as before); the expected answers are trusted's and the mode's:
// a group- or other-writable or foreign workspace is untrusted, other
// permission bits than 0700 are refused, and the setgid, sticky and setuid
// bits are not permission bits.
func TestSEC90Slice5gOwnerWorkspaceChecksMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	lookup := func(x *sec90Fleet) error {
		if x.path {
			_, _, err := x.f.sec90PathLookupAt(x.id())
			return err
		}
		_, _, err := x.f.lookup(x.id())
		return err
	}
	plant := func(t *testing.T, x *sec90Fleet, make func(dir string)) {
		planted := false
		durableHook = func(op durableOp) error {
			if op.Kind == "mkdir" && op.Label == "owner-workspace" && !op.Done && !planted {
				planted = true
				make(x.ws)
			}
			return nil
		}
		t.Cleanup(func() {
			durableHook = nil
			if !planted {
				t.Error("the build never created the workspace")
			}
		})
	}
	for _, c := range sec90FleetModes {
		t.Run(fmt.Sprintf("%v-%d", c.mode, c.owner), func(t *testing.T) {
			var answers [2]error
			var trees [2]map[string]string
			for i, path := range []bool{false, true} {
				x := newSEC90Fleet(t, sec90FleetRouted, path)
				plant(t, x, func(dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Error(err)
					}
					if err := os.Chown(dir, c.owner, c.owner); err != nil {
						t.Error(err)
					}
					if err := os.Chmod(dir, c.mode); err != nil {
						t.Error(err)
					}
				})
				answers[i] = lookup(x)
				durableHook = nil
				trees[i] = sec90FleetTree(t, x)
			}
			if sec90Kind(answers[0]) != sec90Kind(answers[1]) || !errors.Is(answers[0], errWorkspaceMode) != !errors.Is(answers[1], errWorkspaceMode) {
				t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
			}
			if d := sec90ImportTreeDiff(trees[0], trees[1]); len(d) != 0 {
				t.Errorf("the trees differ (product, path): %v", d)
			}
			perm := c.mode.Perm()
			switch {
			case perm&0o022 != 0 || c.owner != 0:
				if !errors.Is(answers[0], errUntrustedNamespace) {
					t.Errorf("an untrusted workspace: %v", answers[0])
				}
			case perm != 0o700:
				if !errors.Is(answers[0], errWorkspaceMode) {
					t.Errorf("a workspace of mode %v: %v", c.mode, answers[0])
				}
			default:
				if answers[0] != nil {
					t.Errorf("a workspace of mode %v: %v", c.mode, answers[0])
				}
			}
		})
	}
	// A workspace replaced inside the build: missing gives the path form's
	// answer; a symlink or a file is trusted's refusal of a symlink (the
	// path form refused a file untyped).
	for _, kind := range []string{"missing", "symlink", "file"} {
		t.Run(kind, func(t *testing.T) {
			var answers [2]error
			for i, path := range []bool{false, true} {
				x := newSEC90Fleet(t, sec90FleetRouted, path)
				made := false
				durableHook = func(op durableOp) error {
					if op.Kind == "mkdir" && op.Label == "owner-workspace" && op.Done {
						made = true
					}
					if op.Kind == "dirfsync" && op.Done && made {
						made = false
						if err := os.Remove(x.ws); err != nil {
							t.Error(err)
						}
						switch kind {
						case "symlink":
							if err := os.Mkdir(x.ws+"-real", 0o700); err != nil {
								t.Error(err)
							}
							if err := os.Symlink(filepath.Base(x.ws)+"-real", x.ws); err != nil {
								t.Error(err)
							}
						case "file":
							if err := os.WriteFile(x.ws, nil, 0o600); err != nil {
								t.Error(err)
							}
						}
					}
					return nil
				}
				answers[i] = lookup(x)
				durableHook = nil
			}
			switch kind {
			case "missing":
				if !os.IsNotExist(answers[0]) || !os.IsNotExist(answers[1]) {
					t.Errorf("%v, the path form %v", answers[0], answers[1])
				}
			default:
				if !errors.Is(answers[0], errUntrustedNamespace) || answers[1] == nil {
					t.Errorf("%v, the path form %v", answers[0], answers[1])
				}
			}
		})
	}
}

// SEC-90 slice 5g: the components above the fleet directory are checked as
// trusted checked them (by path: the pins follow an ancestor's symlink): an
// ancestor that is group-writable or a symlink refuses the build, as the
// path form did, and no manager is built.
func TestSEC90Slice5gOwnerWorkspaceAncestors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, kind := range []string{"group-writable", "symlink"} {
		for _, path := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/path-%v", kind, path), func(t *testing.T) {
				x := newSEC90Fleet(t, sec90FleetRouted, path)
				above := filepath.Dir(x.net)
				switch kind {
				case "group-writable":
					if err := os.Chmod(above, 0o770); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { os.Chmod(above, 0o700) })
				case "symlink":
					if err := os.Rename(above, above+"-real"); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(filepath.Base(above)+"-real", above); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { os.Remove(above); os.Rename(above+"-real", above) })
				}
				var err error
				if path {
					_, _, err = x.f.sec90PathLookupAt(x.id())
				} else {
					_, _, err = x.f.lookup(x.id())
				}
				if !errors.Is(err, errUntrustedNamespace) {
					t.Fatalf("an untrusted ancestor: %v", err)
				}
				if x.f.managers[x.id()] != nil {
					t.Fatal("a manager was built")
				}
			})
		}
	}
}

// SEC-90 slice 5g: the release refuses a fleet directory over its listing
// bound before it reads a route: 2,049 entries, no record read, the runtime
// lock kept.
func TestSEC90Slice5gReleaseListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held-%v", held), func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			sec90FleetRoutes(t, x, 2049)
			x.f.qualification = nil
			lock, err := os.Open(x.net)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			x.f.runtimeLock = lock
			reads, _ := sec90RecordReads(t, func() error {
				if held {
					fleet, err := x.f.pinFleet()
					if err != nil {
						return err
					}
					defer fleet.Close()
					x.f.releaseIdleAt(fleet)
				} else {
					x.f.releaseIdle()
				}
				return nil
			})
			if reads != 0 || x.f.runtimeLock != lock {
				t.Fatalf("a 2,049-entry fleet directory: %d record reads, runtime lock kept %v", reads, x.f.runtimeLock == lock)
			}
		})
	}
}

// SEC-90 slice 5g: the accounting and the manager's check close the
// descriptors they open. The garbage collector is off while descriptors
// are counted, so an *os.File left to its finalizer counts as a leak.
func TestSEC90Slice5gClosesDescriptors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	count := func(t *testing.T, call func() error, refused bool) {
		t.Helper()
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := sec90ImportOpen(t)
		for range 20 {
			if err := call(); (err != nil) != refused {
				t.Fatalf("call: %v (refusal expected: %v)", err, refused)
			}
		}
		if after := sec90ImportOpen(t); after > before {
			t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
		}
	}
	// Each accounting operation, its second owner's manager forgotten after
	// every call, so every call builds it below the fleet directory.
	for _, op := range sec90AccountingOps() {
		if op.name == "import-begin" {
			// A repeated Begin replays its route without an admission; its
			// descriptors are counted by slice 5e's tests.
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			x, run, release := op.build(t, false)
			if release == "*" {
				x.f.qualification = nil
			}
			call := func() error {
				err := run()
				if release != "*" {
					// The fixture's lane again, which the call may have
					// dropped for its release.
					x.f.qualification = sec90FleetLane(x.f.p)
				}
				x.forgetAccountingOwner()
				if op.name == "restore-replay" {
					delete(x.f.managers, x.id())
				}
				return err
			}
			if err := call(); (err != nil) != op.fails {
				t.Fatal(err)
			}
			count(t, call, op.fails)
		})
	}
	// The manager's check refused after it opened the owner workspace (its
	// mode), and passed.
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("lookup/refused-%v", refused), func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetRouted, false)
			mode := os.FileMode(0o700)
			if refused {
				mode = 0o750
			}
			if err := os.Mkdir(x.ws, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(x.ws, mode); err != nil {
				t.Fatal(err)
			}
			count(t, func() error {
				_, _, err := x.f.lookup(x.id())
				delete(x.f.managers, x.id())
				if refused && !errors.Is(err, errWorkspaceMode) {
					return fmt.Errorf("want the mode's refusal: %w", err)
				}
				return err
			}, refused)
		})
	}
}

// SEC-90 slice 5g: crash consistency is unchanged. Each accounting operation
// and its path form (the base's accounting, sec90_slice5g_path_forms and the
// slice 5f path forms) run on identical fixtures; their durable traces
// (every create, write, fsync, mkdir and directory fsync, the directory each
// acts on, and the tree when it runs) must be equal, the release included.
func TestSEC90Slice5gBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90AccountingOps() {
		t.Run(op.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			var answers [2]error
			for i, path := range []bool{false, true} {
				x, run, release := op.build(t, path)
				if release == "*" {
					x.f.qualification = nil
				}
				traces[i] = sec90Slice5dTrace(t, x.net, func() error {
					trace := durableHook
					durableHook = func(o durableOp) error {
						if !o.Done && release != "" && o.Kind == "create" && o.Label == release {
							x.f.qualification = nil
						}
						return trace(o)
					}
					answers[i] = run()
					return nil
				})
			}
			if (answers[0] != nil) != op.fails || sec90Kind(answers[0]) != sec90Kind(answers[1]) {
				t.Fatalf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
			}
			if len(traces[0]) == 0 {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
}

// The accounting has no race suite of its own: its other families' readers
// (Inspect, the checkpoint projection, the cold and deletion receipts, the
// snapshot and export usage) still open the owner workspaces and the network
// workspace's journals by path, so a race of the fleet directory or the
// network workspace reaches them by design (a writer race of the release
// found them touching the sentinel copy). They are remaining slices; the
// move-away tests above check the slice's own steps.

// sec90Slice5gGuardRules are slice 5f's, with the slice's banned callees:
// an operation's accounting never pins the fleet directory again.
func sec90Slice5gGuardRules() sec90GuardRules {
	r := sec90Slice5fGuardRules()
	r.banned = maps.Clone(r.banned)
	for n := range sec90AccountingRepinCallees {
		r.banned["f."+n] = true
	}
	r.extraWorkspaceCallees = maps.Clone(r.extraWorkspaceCallees)
	r.allowedBanned = maps.Clone(r.allowedBanned)
	// The components above the fleet directory are checked by path, as
	// trusted checked them.
	r.extraWorkspaceCallees["ownerWorkspaceAt"] = map[string]bool{"filepath.Dir": true, "trusted": true}
	// (TestSEC90Slice5gOwnerWorkspaceAncestorsOnly pins trusted's argument.)
	r.allowedBanned["ownerWorkspaceAt"] = map[string]bool{"trusted": true}
	// The manager's profile check by path, and the manager build that makes
	// it (NewPersistentManager), are not for a manager the fleet builds.
	r.banned["profileWorkspace"] = true
	r.banned["validateProfile"] = true
	r.banned["NewPersistentManager"] = true
	return r
}

// sec90AccountingRepinCallees are the accounting's forms that pin the fleet
// directory of their own (or build managers through pins of their own).
var sec90AccountingRepinCallees = map[string]bool{"admission": true, "resourceUsage": true, "usage": true, "releaseIdle": true}

// sec90Slice5gGuarded are the slice's functions, by file. resourceUsageWith
// and admissionWith are not: they also call the other families' readers of
// the owner workspaces by path (the cold receipts, the checkpoint
// projection, the deletion receipts, Inspect), which later slices move.
var sec90Slice5gGuarded = map[string]map[string]bool{
	"fleet_journal.go": {"managerAt": true, "ownerWorkspaceAt": true, "newFleetManager": true},
	"fleet.go":         {"usageAt": true, "resourceUsageAt": true, "admissionAt": true, "releaseIdle": true, "releaseIdleAt": true},
}

// SEC-90 slice 5g: the slice's functions use no path primitive of the
// journals (the 5f guard), check the owner workspace's ancestors only by
// trusted, and never reach the accounting's own-pin forms.
func TestSEC90Slice5gJournalPathPrimitivesGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range sec90Slice5gGuarded {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5gGuardRules())
		seen += found
		want += len(names)
		for _, b := range bad {
			t.Error(b)
		}
	}
	if seen != want {
		t.Fatalf("found %d of the %d guarded functions: the table is stale", seen, want)
	}
}

// SEC-90 slice 5g: the guard rejects the bypasses: the owner workspace
// checked by path, opened again by path, the accounting through its own-pin
// forms.
func TestSEC90Slice5gJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\n\n"
	names := map[string]bool{"ownerWorkspaceAt": true, "managerAt": true, "releaseIdleAt": true, "admissionAt": true, "newFleetManager": true}
	for _, c := range []struct{ name, src string }{
		{"workspace stat by path", `func (f *PersistentFleet) ownerWorkspaceAt(fleet *os.File, owner string) error {
	_, e := os.Stat(filepath.Join(f.dir, owner))
	return e
}`},
		{"workspace pinned by path", `func (f *PersistentFleet) ownerWorkspaceAt(fleet *os.File, owner string) error {
	_, e := openJournalRoot(filepath.Join(f.dir, owner))
	return e
}`},
		{"manager checked by validateProfile's path check", `func (f *PersistentFleet) managerAt(fleet *os.File, p Profile) error {
	return profileWorkspace(p)
}`},
		{"release through its own pin", `func (f *PersistentFleet) releaseIdleAt(fleet *os.File) {
	f.releaseIdle()
}`},
		{"admission through its own pins", `func (f *PersistentFleet) admissionAt(fleet *os.File) error {
	return f.admission(nil, "", false)
}`},
		{"usage through its own pins", `func (f *PersistentFleet) releaseIdleAt(fleet *os.File) {
	f.usage(nil)
}`},
		{"manager built by NewPersistentManager", `func newFleetManager(ctx context.Context, p Profile, check func(Profile) error) error {
	_, e := NewPersistentManager(ctx, p)
	return e
}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "bypass.go", header+c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5gGuardRules())
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
}

// sec90AccountingRepins names the calls of the accounting's own-pin forms
// in fn.
func sec90AccountingRepins(fset *token.FileSet, fn *ast.FuncDecl) []string {
	return sec90FleetCallsOf(fset, fn, sec90AccountingRepinCallees)
}

// sec90AccountingBodies are the accounting's bodies (fleet.go): they build
// managers only through the build they are given, never through a pin of
// their own (f.manager) nor the accounting's own-pin forms.
var sec90AccountingBodies = []string{"admissionWith", "resourceUsageWith"}

// sec90AccountingBodyRepins are the callees sec90AccountingBodies must not
// use.
var sec90AccountingBodyRepins = map[string]bool{"manager": true, "entries": true, "admission": true, "resourceUsage": true, "usage": true, "releaseIdle": true}

// sec90FleetCallsOf names the selectors f.<name> in fn for the names given.
func sec90FleetCallsOf(fset *token.FileSet, fn *ast.FuncDecl, names map[string]bool) []string {
	var out []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "f" && names[sel.Sel.Name] {
				out = append(out, fmt.Sprintf("%s: %s uses f.%s", fset.Position(sel.Pos()), fn.Name.Name, sel.Sel.Name))
			}
		}
		return true
	})
	return out
}

// SEC-90 slice 5g: the operations that hold a fleet directory (slice 5f's
// table) account below it: they never call the accounting's own-pin forms
// (f.admission, f.resourceUsage, f.usage, f.releaseIdle); the accounting's
// bodies build managers only through the build they are given; and the
// guard sees such calls.
func TestSEC90Slice5gAccountingRepinGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range sec90FleetHolders {
		want += len(names)
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && slices.Contains(names, fn.Name.Name) {
				seen++
				for _, bad := range sec90AccountingRepins(fset, fn) {
					t.Error(bad)
				}
			}
		}
	}
	if seen != want {
		t.Fatalf("found %d of the %d operations: the table is stale", seen, want)
	}
	// The accounting's bodies build managers only through the build given.
	fleetFile, err := parser.ParseFile(fset, "fleet.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	bodies := 0
	for _, d := range fleetFile.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && slices.Contains(sec90AccountingBodies, fn.Name.Name) {
			bodies++
			for _, bad := range sec90FleetCallsOf(fset, fn, sec90AccountingBodyRepins) {
				t.Error(bad)
			}
		}
	}
	if bodies != len(sec90AccountingBodies) {
		t.Fatalf("found %d of the %d accounting bodies: the table is stale", bodies, len(sec90AccountingBodies))
	}
	body := "package hostruntime\n\nfunc (f *PersistentFleet) admissionWith() { f.manager(fleetEntry{}); f.entries() }\n"
	bodyBypass, err := parser.ParseFile(fset, "bypass.go", body, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if got := sec90FleetCallsOf(fset, bodyBypass.Decls[0].(*ast.FuncDecl), sec90AccountingBodyRepins); len(got) != 2 {
		t.Fatalf("the guard saw %d of 2 re-pins in an accounting body: %v", len(got), got)
	}
	src := "package hostruntime\n\nfunc (f *PersistentFleet) StartProfile() { defer f.releaseIdle(); f.admission(nil, \"\", false); f.resourceUsage(nil); f.usage(nil) }\n"
	bypass, err := parser.ParseFile(fset, "bypass.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if got := sec90AccountingRepins(fset, bypass.Decls[0].(*ast.FuncDecl)); len(got) != 4 {
		t.Fatalf("the guard saw %d of 4 re-pins: %v", len(got), got)
	}
}

// sec90TrustedArgs names the trusted calls in fn whose path is not the
// fleet directory's parent (filepath.Dir(f.dir)).
func sec90TrustedArgs(fset *token.FileSet, fn *ast.FuncDecl) []string {
	var out []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "trusted" {
			return true
		}
		ok = false
		if len(call.Args) == 2 {
			if dir, isCall := call.Args[0].(*ast.CallExpr); isCall && len(dir.Args) == 1 {
				fun, isSel := dir.Fun.(*ast.SelectorExpr)
				arg, isArg := dir.Args[0].(*ast.SelectorExpr)
				if isSel && isArg {
					pkg, _ := fun.X.(*ast.Ident)
					recv, _ := arg.X.(*ast.Ident)
					ok = pkg != nil && pkg.Name == "filepath" && fun.Sel.Name == "Dir" && recv != nil && recv.Name == "f" && arg.Sel.Name == "dir"
				}
			}
		}
		if !ok {
			out = append(out, fmt.Sprintf("%s: %s checks a path other than the fleet directory's parent with trusted", fset.Position(call.Pos()), fn.Name.Name))
		}
		return true
	})
	return out
}

// SEC-90 slice 5g: the owner workspace's check calls trusted only for the
// components above the fleet directory (filepath.Dir(f.dir)), never for the
// owner workspace or the fleet directory, which it checks on their
// descriptors; the guard sees such a call.
func TestSEC90Slice5gOwnerWorkspaceAncestorsOnly(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "fleet_journal.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "ownerWorkspaceAt" {
			seen++
			for _, bad := range sec90TrustedArgs(fset, fn) {
				t.Error(bad)
			}
		}
	}
	if seen != 1 {
		t.Fatalf("found %d ownerWorkspaceAt", seen)
	}
	for _, src := range []string{
		"trusted(filepath.Join(f.dir, owner), true)",
		"trusted(f.dir, true)",
		"trusted(filepath.Dir(p.Workspace), true)",
	} {
		file, err := parser.ParseFile(fset, "bypass.go", "package hostruntime\n\nfunc (f *PersistentFleet) ownerWorkspaceAt() { "+src+" }\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if got := sec90TrustedArgs(fset, file.Decls[0].(*ast.FuncDecl)); len(got) != 1 {
			t.Errorf("the guard accepted %s", src)
		}
	}
}
