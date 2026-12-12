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
func (f *PersistentFleet) entriesAt(dir *os.File) (map[string]fleetEntry, error) {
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
	for _, file := range files {
		if file.IsDir() {
			owner, ok := result[file.Name()]
			if !ok || owner.Owner != file.Name() {
				return nil, ErrRecoveryRequired
			}
		}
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
// through the same descriptor; the manager then checks its workspace as it
// always did (newFleetManager).
func (f *PersistentFleet) managerAt(fleet *os.File, v fleetEntry) (*PersistentManager, error) {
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
	m, e := newFleetManager(f.ctx, p)
	if e != nil {
		return nil, e
	}
	f.managers[v.Owner] = m
	return m, nil
}

// ownerProfile is the owner runtime profile f.manager builds for route v
// (the tenant prune reads it without creating a manager): the fleet's, with
// the owner's workspace below the fleet directory (named by path, as the
// manager's own operations pin it) and the owner's runtime identity.
func (f *PersistentFleet) ownerProfile(v fleetEntry) Profile {
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, v.Owner)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.PersistentNetworkMode = v.NetworkMode
	p.networkWorkspace = f.p.Workspace
	return p
}

// fleetManagerHook is test-only: when set, the fleet builds a new owner's
// manager with it instead of NewPersistentManager, whose profile check needs
// the pinned Firecracker release and launchable artifacts, so package
// fixtures run the fleet's operations past the owner workspace's creation.
// It is nil in production and never configured from the environment.
var fleetManagerHook func(context.Context, Profile) (*PersistentManager, error)

// newFleetManager is NewPersistentManager, or fleetManagerHook when a test
// set it.
func newFleetManager(ctx context.Context, p Profile) (*PersistentManager, error) {
	if fleetManagerHook != nil {
		return fleetManagerHook(ctx, p)
	}
	return NewPersistentManager(ctx, p)
}
