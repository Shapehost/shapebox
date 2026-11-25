package hostruntime

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Root history budget (docs/fleet-route-retention.md §7, §8 item 4).
//
// The reboot inventory refuses a root with more than MaxRebootGraphNodes
// walked entries (directories included) or MaxRebootGraphEdges edges, and the
// service-install drain verifier has the same 16,384-entry walk. Until now
// the 2,048-entry fleet cap was the only thing that stopped admission near
// that bound. Route retention relocates routes and removes no file, so it
// must not ship without its own backstop: every new launch (W1-W5, W7, W8)
// is refused with ErrRootHistoryBudget once the root already holds
// rootHistoryBudget entries. The remaining 10% is headroom for the refused
// node's in-flight records, its stop and recovery tails, and the edges.
//
// Edges are projected by the same count: the inventory emits at most one
// edge per regular file of the lifecycle families on average (route to
// owner, preparation to route, launch to preparation, one per lineage,
// shutdown and network phase), and entries also count directories, which
// have no edges. TestRebootInventoryRetiredRouteStates checks this on the
// inventory fixtures.
//
// A repair route (W6) and every replay of an existing route are not new
// launches: they are never refused by the budget.

// rootHistoryBudget is 90% of the reboot inventory's entry bound.
const rootHistoryBudget = MaxRebootGraphNodes * 9 / 10

// fleetRouteRetentionState is the process's history budget observation.
type fleetRouteRetentionState struct {
	refusals uint64
	last     int
}

// rootHistoryEntries counts every name below root, as the reboot inventory
// walks it: directories and every other object, never following a symlink.
// It stops once the count passes limit, and never lists more names of one
// directory than that.
//
// The walk runs under f.mu while owner managers keep working: a disposal or
// cleanup may remove a subdirectory between its listing and its walk. A
// subdirectory that no longer exists holds no entries, so it counts as
// listed; any other error, and a missing root, fails closed.
func rootHistoryEntries(root string, limit int) (int, error) {
	count := 0
	var walk func(dir string) error
	walk = func(dir string) error {
		d, err := os.Open(dir)
		if err != nil {
			if dir != root && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		names, err := d.ReadDir(limit - count + 1)
		d.Close()
		if err == io.EOF {
			err = nil
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			count++
			if count > limit {
				return nil
			}
			// DirEntry reports the entry's own type: a symlink is never
			// followed.
			if name.IsDir() {
				if err = walk(filepath.Join(dir, name.Name())); err != nil {
					return err
				}
				if count > limit {
					return nil
				}
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return 0, err
	}
	return count, nil
}

// rootHistoryAdmission refuses a new launch once the root holds
// rootHistoryBudget entries. Called with f.mu held, on a writer's absent
// branch, before its first durable record. An unreadable root fails closed.
func (f *PersistentFleet) rootHistoryAdmission() error {
	n, err := rootHistoryEntries(f.p.Workspace, rootHistoryBudget)
	if err != nil {
		return err
	}
	f.routeRetention.last = n
	if n >= rootHistoryBudget {
		f.routeRetention.refusals++
		return ErrRootHistoryBudget
	}
	return nil
}

// FleetRouteOccupancy reports the fleet's route and history occupancy. Like
// GenerationMetrics, it carries only counts: never IDs, paths or error text.
type FleetRouteOccupancy struct {
	Version int `json:"version"`
	// LiveRoutes counts fleet/<op>.json routes; Owners counts owner routes.
	LiveRoutes int `json:"live_routes"`
	Owners     int `json:"owners"`
	// RetiredRoutes counts fleet/<owner>/retired-routes/<op>.json copies.
	RetiredRoutes int `json:"retired_routes"`
	// FleetEntries is the fleet directory's entry count (cap 2,048).
	FleetEntries int `json:"fleet_entries"`
	// RootEntries is the root's walked entry count, the reboot inventory's
	// projected size; RootBudget is the admission budget against it.
	RootEntries int `json:"root_entries"`
	RootBudget  int `json:"root_budget"`
	// BudgetRefusals counts launches refused by the budget since start.
	BudgetRefusals uint64 `json:"budget_refusals"`
}

// FleetRouteOccupancy reads the occupancy under f.mu.
func (f *PersistentFleet) FleetRouteOccupancy() (FleetRouteOccupancy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return FleetRouteOccupancy{}, ErrInvalid
	}
	entries, err := f.entries()
	if err != nil {
		return FleetRouteOccupancy{}, err
	}
	names, err := os.ReadDir(f.dir)
	if err != nil {
		return FleetRouteOccupancy{}, err
	}
	out := FleetRouteOccupancy{Version: 1, LiveRoutes: len(entries), FleetEntries: len(names), RootBudget: rootHistoryBudget, BudgetRefusals: f.routeRetention.refusals}
	for _, owner := range fleetOwners(entries) {
		out.Owners++
		retired, err := os.ReadDir(filepath.Join(f.dir, owner, fleetRetiredRouteFamily))
		if err != nil && !os.IsNotExist(err) {
			return FleetRouteOccupancy{}, err
		}
		out.RetiredRoutes += len(retired)
	}
	if out.RootEntries, err = rootHistoryEntries(f.p.Workspace, MaxRebootGraphNodes); err != nil {
		return FleetRouteOccupancy{}, err
	}
	return out, nil
}
