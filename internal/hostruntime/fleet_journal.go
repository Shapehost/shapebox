package hostruntime

// SEC-90 slice 5f: the fleet directory held by descriptor for a whole
// operation.
//
// The fleet's operations read the route records (entries), published a new
// route (writeRoute) and created the owner workspace (manager) each through
// a pin of their own: entries and writeRoute pinned the fleet directory's
// parent by path and opened the fleet directory below it every time, and
// manager created the owner workspace by path (os.Mkdir) and fsynced the
// fleet directory by path (syncDir, which follows a symlink). After an
// exchange of the fleet directory or its parent between two of those steps
// (renameat2 RENAME_EXCHANGE), an operation would publish a route into, or
// create an owner workspace in, a directory other than the one whose routes
// it read.
//
// An operation now pins the fleet directory's parent once without following
// a final symlink, opens the fleet directory below it with openat2 (no
// symlink or magic link in any component, never above the pin), checks both
// on their descriptors as entries checked them, and lists and reads the
// routes (entriesAt), publishes a route (writeRouteAt) and creates and
// fsyncs the owner workspace (managerAt) below that one descriptor. The
// operations that already pinned the network workspace (the publication
// import, slice 5e, and the snapshot restore) open the fleet directory below
// that pin. There is no path fallback: without openat2 the operation
// refuses.
//
// Crash consistency is unchanged: the same records are read, written and
// fsynced, and the same directories created and fsynced, in the same order
// and with the same durability labels.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// fleetOpenedHook is test-only: when set, it is called with every directory
// an operation pins or opens to reach the fleet directory (the fleet
// directory's parent and the fleet directory), before their checks, so a
// test can move the opened directory away inside a product call. It is nil
// in production and never configured from the environment.
var fleetOpenedHook func(*os.File)

// checkFleetPin is entries' check of the fleet directory and its parent
// (SEC-85), on a descriptor: a directory of the current user that is not
// group- or other-writable.
func checkFleetPin(d *os.File) error {
	st, e := journalStat(d)
	if e != nil {
		return e
	}
	if !journalFleetDirectory(st) {
		return ErrRecoveryRequired
	}
	return nil
}

// openFleetBelow opens the fleet directory name below its pinned parent and
// checks both on their descriptors, as entries checked them. Every failure
// is entries' refusal (ErrRecoveryRequired). The caller closes the fleet
// directory.
func openFleetBelow(parent *os.File, name string) (*os.File, error) {
	fleet, e := openJournalBeneath(parent, name)
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	if fleetOpenedHook != nil {
		fleetOpenedHook(fleet)
	}
	for _, d := range []*os.File{parent, fleet} {
		if checkFleetPin(d) != nil {
			fleet.Close()
			return nil, ErrRecoveryRequired
		}
	}
	return fleet, nil
}

// pinFleet pins the fleet directory's parent without following a final
// symlink and opens the fleet directory below it, both checked
// (openFleetBelow). Every failure is entries' refusal (ErrRecoveryRequired).
func (f *PersistentFleet) pinFleet() (*os.File, error) {
	parent, e := openJournalRoot(filepath.Dir(f.dir))
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer parent.Close()
	if fleetOpenedHook != nil {
		fleetOpenedHook(parent)
	}
	return openFleetBelow(parent, filepath.Base(f.dir))
}

// openFleetAt opens the fleet directory below the pinned network workspace,
// for the operations that pinned it (the publication import and the
// snapshot restore). A fleet directory that is not the network workspace's
// child (only package fixtures build one) is opened below its own parent,
// pinned as pinFleet pins it.
func (f *PersistentFleet) openFleetAt(network *os.File) (*os.File, error) {
	if filepath.Dir(f.dir) == filepath.Clean(network.Name()) {
		return openFleetBelow(network, filepath.Base(f.dir))
	}
	return f.pinFleet()
}

// entries reads the route records through a pin of its own (pinFleet), for
// the operations that hold no fleet directory.
func (f *PersistentFleet) entries() (map[string]fleetEntry, error) {
	fleet, e := f.pinFleet()
	if e != nil {
		return nil, e
	}
	defer fleet.Close()
	return f.entriesAt(fleet)
}

// entriesAt reads the route records below the pinned fleet directory: listed
// (at most 2048 entries, refused before any record is read) through a fresh
// descriptor of it, so the held descriptor's offset never moves, and read and
// made durable below it (SEC-86).
func (f *PersistentFleet) entriesAt(dir *os.File, staged ...*damageFleetStage) (map[string]fleetEntry, error) {
	var stage *damageFleetStage
	if len(staged) > 1 {
		return nil, ErrRecoveryRequired
	}
	if len(staged) == 1 {
		stage = staged[0]
	}
	result := map[string]fleetEntry{}
	list, e := openJournalBeneath(dir, ".")
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	files, e := list.ReadDir(-1)
	list.Close()
	if e != nil || len(files) > 2048 {
		return nil, ErrRecoveryRequired
	}
	slices.SortFunc(files, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, file := range files {
		if file.IsDir() {
			if !operationPattern.MatchString(file.Name()) {
				return nil, ErrRecoveryRequired
			}
			continue
		}
		name := file.Name()
		if len(name) != 37 || name[32:] != ".json" {
			return nil, ErrRecoveryRequired
		}
		raw, e := readJournalAt(dir, name, true)
		var v fleetEntry
		if e != nil || decode(raw, &v) != nil || !f.validRouteRecord(v, name[:32]) {
			return nil, ErrRecoveryRequired
		}
		result[v.OperationID] = v
	}
	// One directory barrier for every record read above (see scanJournal).
	if len(result) > 0 {
		if e := syncJournalDir(dir); e != nil {
			return nil, e
		}
	}
	// An interrupted recovery can have a private workspace before it
	// has a live route. Check the source reservation under this same
	// fleet descriptor and reject collisions with any live identity.
	// Leave held workspaces out of result so ordinary lookups cannot
	// construct managers for them or treat them as pending starts.
	if err := f.checkFleetOwnersAt(dir, files, result, stage); err != nil {
		return nil, err
	}
	uids := map[uint32]string{}
	for _, v := range result {
		owner, ok := result[v.Owner]
		if !ok || owner.Owner != v.Owner || owner.NetworkMode != v.NetworkMode || !sameRuntimeProfile(owner.RuntimeProfile, v.RuntimeProfile) || owner.RuntimeUID != v.RuntimeUID || owner.RuntimeGID != v.RuntimeGID {
			return nil, ErrRecoveryRequired
		}
		if other, ok := uids[v.RuntimeUID]; ok && other != v.Owner {
			return nil, ErrRecoveryRequired
		}
		uids[v.RuntimeUID] = v.Owner
	}
	return result, nil
}

// writeRoute publishes the route record id through a pin of its own
// (pinFleet), for the operations that hold no fleet directory.
func (f *PersistentFleet) writeRoute(id string, v fleetEntry) error {
	fleet, e := f.pinFleet()
	if e != nil {
		return e
	}
	defer fleet.Close()
	return writeExclusiveAt(fleet, id+".json", v)
}

// writeRouteAt publishes the route record id below the pinned fleet
// directory: created there with O_EXCL and the directory fsynced through
// the same descriptor.
func (f *PersistentFleet) writeRouteAt(fleet *os.File, id string, v fleetEntry) error {
	return writeExclusiveAt(fleet, id+".json", v)
}

// manager returns the owner's manager, creating its workspace through a pin
// of its own (pinFleet) for the operations that hold no fleet directory. A
// manager already built makes no file system call.
func (f *PersistentFleet) manager(v fleetEntry) (*PersistentManager, error) {
	if m := f.managers[v.Owner]; m != nil {
		return f.builtManager(m, v)
	}
	fleet, e := f.pinFleet()
	if e != nil {
		return nil, e
	}
	defer fleet.Close()
	return f.managerAt(fleet, v)
}

// builtManager is the manager already built for v's owner, refused unless
// it runs v's runtime profile.
func (f *PersistentFleet) builtManager(m *PersistentManager, v fleetEntry) (*PersistentManager, error) {
	if !sameRuntimeProfile(m.p.RuntimeProfile, v.RuntimeProfile) || m.p.RuntimeProfileSHA256 != v.RuntimeProfileSHA256 {
		return nil, ErrRecoveryRequired
	}
	return m, nil
}

// managerAt returns the owner's manager. A new one gets its workspace
// created below the pinned fleet directory (mkdirat, mode 0700, an existing
// one accepted, as the path form's os.Mkdir) and the fleet directory fsynced
// through the same descriptor; the manager's profile check then checks that
// workspace below the same descriptor (ownerWorkspaceAt, SEC-90 slice 5g),
// where it checked it by path.
func (f *PersistentFleet) managerAt(fleet *os.File, v fleetEntry) (*PersistentManager, error) {
	return f.managerWithNetworkAt(nil, fleet, v, false)
}

func (f *PersistentFleet) managerWithNetworkAt(network, fleet *os.File, v fleetEntry, newRoute bool) (*PersistentManager, error) {
	if m := f.managers[v.Owner]; m != nil {
		return f.builtManager(m, v)
	}
	p := f.ownerProfile(v)
	// Accounting builds managers too. A scan between retries must never
	// turn a lost workspace into an apparently interrupted restore.
	// A restart route aliases its owner without carrying its manifest.
	if !newRoute && (v.RestoreManifestSHA256 != "" || v.OperationID != v.Owner) {
		if _, err := lstatJournalAt(fleet, v.Owner); err != nil {
			if !os.IsNotExist(err) {
				return nil, ErrProfileConflict
			}
			if network == nil {
				network, err = pinPublicationRoot(f.p.Workspace)
				if err != nil {
					return nil, ErrProfileConflict
				}
				defer network.Close()
			}
			if err := snapshotRestoreMayCreateAt(network, v.Owner); err != nil {
				return nil, err
			}
		}
	}
	if e := durableNamespace("mkdir", "owner-workspace", func() error { return mkdirJournalAt(fleet, v.Owner) }); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := syncJournalDir(fleet); e != nil {
		return nil, e
	}
	m, e := newFleetManager(f.ctx, p, func(Profile) error { return f.ownerWorkspaceAt(fleet, v.Owner) })
	if e != nil {
		return nil, e
	}
	f.managers[v.Owner] = m
	return m, nil
}

// ownerWorkspaceAt is the profile check of a new owner's workspace
// (profileWorkspace: trusted, then mode 0700) for the manager managerAt
// builds, made on descriptors (SEC-90 slice 5g). The owner workspace is
// opened below the pinned fleet directory (openat2: no symlink or magic link
// in any component, never above the fleet directory) and checked on its
// descriptor with trusted's rule; the fleet directory is checked on its
// descriptor with trusted's rule; the components above the fleet directory
// are checked by path, as trusted checked them (a pin does not show a
// symlinked ancestor, which trusted refuses; pinFleet and openFleetAt checked
// the fleet directory's parent on its descriptor when they pinned it); then
// the owner workspace's permission bits must be 0700. The refusals are
// trusted's and profileWorkspace's, in trusted's order (the workspace first,
// then each ancestor, then the mode). A symlink or another object where the
// owner workspace belongs is trusted's refusal of a symlink
// (errUntrustedNamespace); the path form refused another object untyped.
func (f *PersistentFleet) ownerWorkspaceAt(fleet *os.File, owner string) error {
	ws, e := openJournalBeneath(fleet, owner)
	if journalLinkRefused(e) {
		return errUntrustedNamespace
	}
	if e != nil {
		return e
	}
	defer ws.Close()
	st, e := journalStat(ws)
	if e != nil {
		return e
	}
	if !journalTrustedDirectory(st) {
		return errUntrustedNamespace
	}
	parent, e := journalStat(fleet)
	if e != nil {
		return e
	}
	if !journalTrustedDirectory(parent) {
		return errUntrustedNamespace
	}
	if e = trusted(filepath.Dir(f.dir), true); e != nil {
		return e
	}
	if st.Mode&0o777 != 0o700 {
		return errWorkspaceMode
	}
	if _, err := lstatJournalAt(ws, damageAllocationJournal); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	return nil
}

// fleetManagerHook is test-only: when set, the fleet builds a new owner's
// manager with it instead of NewPersistentManager, whose profile check needs
// the pinned Firecracker release and launchable artifacts, so package
// fixtures run the fleet's operations past the owner workspace's creation
// (and its check, which newFleetManager still makes). It is nil in
// production and never configured from the environment.
var fleetManagerHook func(context.Context, Profile) (*PersistentManager, error)

// newFleetManager is NewPersistentManager with the given check of the owner
// workspace (newPersistentManagerWith), or, when a test set fleetManagerHook,
// that check and then the hook.
func newFleetManager(ctx context.Context, p Profile, check func(Profile) error) (*PersistentManager, error) {
	if fleetManagerHook != nil {
		if e := check(p); e != nil {
			return nil, e
		}
		return fleetManagerHook(ctx, p)
	}
	return newPersistentManagerWith(ctx, p, check)
}

// Only the current guarded launch can account for its staged workspace.
// The reservation remains mandatory and never enters the route index.
type damageFleetStage struct {
	id     string
	root   *os.File
	verify func() error
}

func (f *PersistentFleet) checkFleetOwnersAt(dir *os.File, files []os.DirEntry, entries map[string]fleetEntry, stage *damageFleetStage) error {
	var held map[string]bool
	for _, file := range files {
		if !file.IsDir() {
			continue
		}
		id := file.Name()
		if owner, ok := entries[id]; ok {
			if owner.Owner != id {
				return ErrRecoveryRequired
			}
			continue
		}
		// Ordinary lookups must not depend on unrelated checkpoint journals.
		if held == nil {
			var err error
			held, _, err = f.damageReservationsAt(dir, entries)
			if err != nil {
				return err
			}
		}
		if !held[id] {
			return ErrRecoveryRequired
		}
		if stage != nil && stage.id == id {
			if stage.root == nil || stage.verify == nil || sameJournalEntry(dir, id, stage.root) != nil {
				return ErrRecoveryRequired
			}
			if err := stage.verify(); err != nil {
				return err
			}
			if sameJournalEntry(dir, id, stage.root) != nil {
				return ErrRecoveryRequired
			}
			stage = nil
			continue
		}
		if !heldDamageWorkspace(dir, id) {
			return ErrRecoveryRequired
		}
	}
	if stage != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Check an empty or missing workspace against the caller's existing
// route snapshot. Never reread and resync routes during manager creation.
func (f *PersistentFleet) lookupManagerAt(dir *os.File, entries map[string]fleetEntry, v fleetEntry) (*PersistentManager, error) {
	if f.managers[v.Owner] == nil && len(fleetOwners(entries)) > 1 {
		ws, err := openJournalBeneath(dir, v.Owner)
		pending := os.IsNotExist(err)
		if err == nil {
			names, e := listJournalAt(ws, 1)
			ws.Close()
			if e != nil {
				return nil, e
			}
			pending = len(names) == 0
		}
		if pending {
			if _, _, e := f.damageReservationsAt(dir, entries); e != nil {
				return nil, e
			}
		}
	}
	return f.managerAt(dir, v)
}
