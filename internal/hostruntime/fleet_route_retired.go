package hostruntime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
)

// Fleet route retention, release N (docs/fleet-route-retention.md §6, §9).
//
// A later release retires a dead non-owner route fleet/X.json by copying its
// exact bytes to its owner's fleet/O/retired-routes/X.json, and only then
// unlinking the live name (§3.1). This release ships every reader of that
// state and retires nothing: no product path calls retireFleetRoutes
// (TestFleetRouteRetirementHasNoProductCaller).
//
// A route is the reuse witness of its operation (§1, class A): eight writers
// treat "no route" as "new operation". So every such writer, and the class B
// and R5 readers, also consult the retired copy on its absent branch. A copy
// is never re-created as a live route: a writer either returns the owner's
// own replay or refuses.

// fleetRetiredRouteFamily is the owner-private directory of retired routes.
const fleetRetiredRouteFamily = "retired-routes"

// FleetRetiredRouteFamily names that directory for out-of-package verifiers
// (the service-install drain verifier).
const FleetRetiredRouteFamily = fleetRetiredRouteFamily

// ErrRootHistoryBudget is the typed capacity refusal of the root history
// budget (fleet_history_budget.go). It wraps ErrBusy, so every existing
// caller and wire mapping keeps treating it as a capacity refusal.
var ErrRootHistoryBudget = errors.Join(ErrBusy, errors.New("root history budget reached"))

// fleetRetiredRoutePath is the path of operation id's retired route under
// owner's private workspace.
func fleetRetiredRoutePath(fleetDir, owner, id string) string {
	return filepath.Join(fleetDir, owner, fleetRetiredRouteFamily, id+".json")
}

// retiredRoute returns owner's retired copy of route id, its exact bytes, and
// whether it exists. Absence of the directory or the name is absence. Any
// other state is damage and fails closed: a non-directory or foreign
// directory, a non-0600 or foreign file, a record that is not a valid route
// of this fleet, a copy of an owner route, a copy whose owner or name differs
// from its location, or one whose runtime identity differs from the owner
// route. entries is the live route map read under f.mu.
func (f *PersistentFleet) retiredRoute(entries map[string]fleetEntry, owner, id string) (fleetEntry, []byte, bool, error) {
	var zero fleetEntry
	if !operationPattern.MatchString(owner) || !operationPattern.MatchString(id) {
		return zero, nil, false, ErrInvalid
	}
	dir := filepath.Join(f.dir, owner, fleetRetiredRouteFamily)
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return zero, nil, false, nil
	}
	if err != nil {
		return zero, nil, false, err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return zero, nil, false, ErrRecoveryRequired
	}
	name := filepath.Join(dir, id+".json")
	if _, err = os.Lstat(name); os.IsNotExist(err) {
		return zero, nil, false, nil
	} else if err != nil {
		return zero, nil, false, err
	}
	// Durable read: the record's data, then the directory's listing.
	raw, err := readJournalMode(name, true)
	if err != nil {
		if os.IsNotExist(err) {
			return zero, nil, false, ErrRecoveryRequired
		}
		return zero, nil, false, err
	}
	var v fleetEntry
	if decode(raw, &v) != nil || !f.validRouteRecord(v, id) || v.Owner != owner || id == owner {
		return zero, nil, false, ErrRecoveryRequired
	}
	o, ok := entries[owner]
	if !ok || o.Owner != owner || o.NetworkMode != v.NetworkMode || !sameRuntimeProfile(o.RuntimeProfile, v.RuntimeProfile) || o.RuntimeUID != v.RuntimeUID || o.RuntimeGID != v.RuntimeGID {
		return zero, nil, false, ErrRecoveryRequired
	}
	// T1 (both names present): the copy must be the live route's bytes.
	if _, live := entries[id]; live {
		current, err := readJournalFile(filepath.Join(f.dir, id+".json"), false)
		if err != nil || !bytes.Equal(current, raw) {
			return zero, nil, false, ErrRecoveryRequired
		}
	}
	return v, raw, true, nil
}

// fleetOwners lists the owner routes of entries in a stable order.
func fleetOwners(entries map[string]fleetEntry) []string {
	var owners []string
	for id, v := range entries {
		if v.Owner == id {
			owners = append(owners, id)
		}
	}
	sort.Strings(owners)
	return owners
}

// retiredRouteAnywhere looks for a retired copy of id under every owner. A
// command names its owner, but a copy under any other owner still proves that
// id was routed once: it is never a new operation.
func (f *PersistentFleet) retiredRouteAnywhere(entries map[string]fleetEntry, id string) (fleetEntry, bool, error) {
	for _, owner := range fleetOwners(entries) {
		v, _, ok, err := f.retiredRoute(entries, owner, id)
		if err != nil || ok {
			return v, ok, err
		}
	}
	return fleetEntry{}, false, nil
}

// refuseRetiredRouteReuse is the absent-branch check of a class A or B site
// that has no owner replay to return: a retired copy of id anywhere is a
// conflict, never permission to write fleet/<id>.json again.
func (f *PersistentFleet) refuseRetiredRouteReuse(entries map[string]fleetEntry, id string) error {
	_, found, err := f.retiredRouteAnywhere(entries, id)
	if err != nil {
		return err
	}
	if found {
		return ErrProfileConflict
	}
	return nil
}

// retiredRouteReplay is the absent-branch check of a non-owner writer whose
// owner records can hold a replay (W2). It returns the retired copy only when
// it is under owner and exactly equals want; any other copy refuses.
func (f *PersistentFleet) retiredRouteReplay(entries map[string]fleetEntry, owner string, want fleetEntry) (bool, error) {
	v, found, err := f.retiredRouteAnywhere(entries, want.OperationID)
	if err != nil || !found {
		return false, err
	}
	if v.Owner != owner || !sameFleetEntry(v, want) {
		return false, ErrProfileConflict
	}
	return true, nil
}

// retiredRoutesAbsent requires that an owner workspace holds no retired
// route: the directory is absent, or present and empty. Any retired copy, and
// any unreadable or foreign directory, is ErrRecoveryRequired.
func retiredRoutesAbsent(ownerWorkspace string) error {
	dir := filepath.Join(ownerWorkspace, fleetRetiredRouteFamily)
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return ErrRecoveryRequired
	}
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 0 {
		return ErrRecoveryRequired
	}
	return nil
}
