//go:build linux

package hostruntime

// SEC-90 slice 5g: the base's path forms of the fleet's runtime lock
// release (releaseIdle: the routes read through a pin of their own, then
// each manager built through another, f.manager) and of a new owner
// manager's build with its profile check of the owner workspace by path
// (managerAt, with NewPersistentManager's validateProfile check:
// profileWorkspace), copied from the base. The accounting's own path forms
// are the forms the product keeps for the operations that hold no fleet
// directory (usage, resourceUsage, admission: each manager built through a
// pin of its own), which the slice 5e and 5f path forms call.

import "os"

// sec90PathReleaseIdle is the base's releaseIdle.
func (f *PersistentFleet) sec90PathReleaseIdle() {
	if f.qualification != nil {
		return
	}
	entries, e := f.entries()
	if e != nil {
		return
	}
	active, _, e := f.usage(entries)
	if e == nil && active == 0 && f.runtimeLock != nil {
		f.runtimeLock.Close()
		f.runtimeLock = nil
	}
}

// sec90PathManagerAt is the base's managerAt: the new owner workspace
// created below the fleet directory, then checked by path by the manager's
// profile check (validateProfile's profileWorkspace, which newFleetManager
// also makes before fleetManagerHook).
func (f *PersistentFleet) sec90PathManagerAt(fleet *os.File, v fleetEntry) (*PersistentManager, error) {
	if m := f.managers[v.Owner]; m != nil {
		return f.builtManager(m, v)
	}
	p := f.ownerProfile(v)
	if e := durableNamespace("mkdir", "owner-workspace", func() error { return mkdirJournalAt(fleet, v.Owner) }); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := syncJournalDir(fleet); e != nil {
		return nil, e
	}
	m, e := newFleetManager(f.ctx, p, profileWorkspace)
	if e != nil {
		return nil, e
	}
	f.managers[v.Owner] = m
	return m, nil
}

// sec90PathLookupAt is lookup with the base's manager build
// (sec90PathManagerAt).
func (f *PersistentFleet) sec90PathLookupAt(id string) (*PersistentManager, fleetEntry, error) {
	var zero fleetEntry
	fleet, e := f.pinFleet()
	if e != nil {
		return nil, zero, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return nil, zero, e
	}
	v, ok := entries[id]
	if !ok {
		return nil, zero, ErrNotFound
	}
	m, e := f.sec90PathManagerAt(fleet, v)
	return m, v, e
}
