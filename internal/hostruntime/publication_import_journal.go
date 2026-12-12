package hostruntime

// SEC-90 slice 5e: the publication import's records and journals held by
// descriptor.
//
// The publication import (BeginPublicationRestore, the chunk writes, the
// seal, the start and its lookup) and its abort (AbortPublicationRestore and
// its lookup) read and wrote their records by path: the route alias in the
// fleet directory, the owner workspace's markers (publication-import.json,
// restore.json, publication-import-disks.json, restore-prepared.json,
// publication-import-prepared.json), the owner's allocation journal
// (publication-import-allocation) and the network workspace's abort journal
// (publication-import-aborts). A writer checked the directory by path
// (trusted) and then opened it by path again; a reader checked a journal by
// path (trusted, lstat) and then listed it and read each record by its full
// path. After an exchange of a directory with a symlink between the check and
// the open (renameat2 RENAME_EXCHANGE), a reader would trust, and a writer
// would publish into, a directory other than the one it checked.
//
// Each operation now pins the network workspace once without following a
// final symlink, and opens the fleet directory, the owner workspace and every
// journal it reads or writes below that pin with openat2 (no symlink or magic
// link in any component, never above the pin). Each is checked on its
// descriptor as the path form checked it by path (trusted's rule for the
// directory a record is created in and for the lifecycle journal the abort
// lists, exactly mode 0700 for the allocation and abort journals), and the
// ancestors trusted also checked are checked by path, as before. A writer
// keeps the directory it judged: records are created (O_TMPFILE, then
// linkat, or O_EXCL), read, listed, unlinked and fsynced below the
// descriptors. There is no path fallback: without openat2 the operation
// refuses.
//
// Crash consistency is unchanged: the same records are written, linked, read
// and fsynced, and the same directories created and fsynced, in the same
// order and with the same durability labels.

import (
	"os"
	"path/filepath"
)

// Journals of the publication import below a workspace.
const (
	// publicationAllocationName is the owner's allocation journal.
	publicationAllocationName = "publication-import-allocation"
	// publicationAbortsName is the network workspace's abort journal.
	publicationAbortsName = "publication-import-aborts"
)

// publicationJournalOpenedHook is test-only: when set, it is called with
// every directory the publication import pins or opens (the network
// workspace, the fleet directory, the owner workspace and each journal),
// before its checks, so a test can move the opened directory away inside a
// product call. It is nil in production and never configured from the
// environment.
var publicationJournalOpenedHook func(*os.File)

// pinPublicationRoot pins root without following a final symlink. It makes
// no check: the path forms checked a pinned directory only where they created
// a record in it (publicationTrusted). A missing root is returned as is
// (os.IsNotExist); a root that is a symlink or not a directory is trusted's
// refusal (errUntrustedNamespace), which the path forms' trusted checks gave
// for a symlink in the protected namespace.
func pinPublicationRoot(root string) (*os.File, error) {
	r, e := openJournalRoot(root)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if publicationJournalOpenedHook != nil {
		publicationJournalOpenedHook(r)
	}
	return r, nil
}

// openPublicationDir opens the directory name below dir with openat2, without
// a check. A missing directory is returned as is (os.IsNotExist); a symlink
// or another object is trusted's refusal (errUntrustedNamespace), as for
// pinPublicationRoot.
func openPublicationDir(dir *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(dir, name)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if publicationJournalOpenedHook != nil {
		publicationJournalOpenedHook(d)
	}
	return d, nil
}

// pinPublicationNetwork pins the network workspace: the abort journal's
// root, and the fleet directory's parent.
func (f *PersistentFleet) pinPublicationNetwork() (*os.File, error) {
	return pinPublicationRoot(f.p.Workspace)
}

// pinPublicationNetworkForImport is pinPublicationNetwork for the operations
// that need the fleet (all but the lookup): a missing network workspace is
// ErrRecoveryRequired, the refusal the path forms reached at the fleet
// directory's read (entries).
func (f *PersistentFleet) pinPublicationNetworkForImport() (*os.File, error) {
	network, e := f.pinPublicationNetwork()
	if os.IsNotExist(e) {
		return nil, ErrRecoveryRequired
	}
	return network, e
}

// openPublicationFleet opens the fleet directory below the pinned network
// workspace. A fleet directory that is not the network workspace's child
// (only package fixtures build one) is opened below its own parent, pinned
// as the network workspace is.
func (f *PersistentFleet) openPublicationFleet(network *os.File) (*os.File, error) {
	if filepath.Dir(f.dir) == filepath.Clean(network.Name()) {
		return openPublicationDir(network, filepath.Base(f.dir))
	}
	parent, e := pinPublicationRoot(filepath.Dir(f.dir))
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	return openPublicationDir(parent, filepath.Base(f.dir))
}

// openPublicationOwnerBelow opens the fleet directory and the owner
// workspace below the pinned network workspace and returns the owner
// workspace, which the caller closes.
func (f *PersistentFleet) openPublicationOwnerBelow(network *os.File, owner string) (*os.File, error) {
	fleet, e := f.openPublicationFleet(network)
	if e != nil {
		return nil, e
	}
	defer fleet.Close()
	return openPublicationDir(fleet, owner)
}

// pinPublicationOwner pins the fleet directory's parent (the network
// workspace) and opens the fleet directory and the owner workspace below it,
// for the operations that read no abort (the lookup and the accounting's
// proof); it returns the owner workspace, which the caller closes. A
// missing directory is returned as is (os.IsNotExist).
func (f *PersistentFleet) pinPublicationOwner(owner string) (*os.File, error) {
	parent, e := pinPublicationRoot(filepath.Dir(f.dir))
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	fleet, e := openPublicationDir(parent, filepath.Base(f.dir))
	if e != nil {
		return nil, e
	}
	defer fleet.Close()
	return openPublicationDir(fleet, owner)
}

// publicationTrusted is trusted(dir, true) of the path form, on the pinned
// directory: the directory itself is checked on its descriptor (a root-owned
// directory that is not group- or other-writable), and its ancestors, which
// the reader never opens, by path as trusted checks them.
func publicationTrusted(dir *os.File) error {
	st, e := journalStat(dir)
	if e != nil {
		return e
	}
	if !journalTrustedDirectory(st) {
		return errUntrustedNamespace
	}
	return trusted(filepath.Dir(dir.Name()), true)
}

// openPublicationTrustedDir opens the journal name below root and checks it
// as trusted(path, true) checked it by path (publicationTrusted). A missing
// journal is returned as is (os.IsNotExist); a symlink or another object is
// trusted's refusal (errUntrustedNamespace).
func openPublicationTrustedDir(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if publicationJournalOpenedHook != nil {
		publicationJournalOpenedHook(d)
	}
	if e = publicationTrusted(d); e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}

// ensurePublicationTrustedDir creates the journal name below root (mkdirat,
// mode 0700, an existing one accepted) with the durability label of the path
// form's mkdir, and returns it checked as trusted checked it by path. held is
// the journal the caller already read (nil if it was missing): it must still
// be the directory at its name, and is checked again and returned. The
// caller makes root's entry durable.
func ensurePublicationTrustedDir(root *os.File, name, label string, held *os.File) (*os.File, error) {
	e := durableNamespace("mkdir", label, func() error { return mkdirJournalAt(root, name) })
	if e != nil && !os.IsExist(e) {
		return nil, e
	}
	if held == nil {
		return openPublicationTrustedDir(root, name)
	}
	if e = sameJournalEntry(root, name, held); e != nil {
		return nil, e
	}
	if e = publicationTrusted(held); e != nil {
		return nil, e
	}
	return held, nil
}

// publicationNeverStartedAt is the abort's proof that the owner never
// started: the lifecycle journal below the pinned owner workspace is missing
// or empty. The journal is checked as trusted(path, true) checked it by path.
func publicationNeverStartedAt(ws *os.File) error {
	d, e := openPublicationTrustedDir(ws, persistentJournalName)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer d.Close()
	names, e := listJournalAt(d, 1)
	if e != nil {
		return e
	}
	if len(names) != 0 {
		return ErrProfileConflict
	}
	return nil
}

// publicationAbortSettled is the accounting's proof that an aborted import
// left nothing: the owner never started and its pair is absent, both read
// below one pin of the owner workspace. A missing owner workspace holds
// neither, as the path forms found.
func (f *PersistentFleet) publicationAbortSettled(v fleetEntry, spec PublicationRestoreSpec) error {
	ws, e := f.pinPublicationOwner(v.Owner)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer ws.Close()
	if e = publicationNeverStartedAt(ws); e != nil {
		return e
	}
	return publicationImportPairAbsentAt(ws, f.publicationAbortProfile(v), spec)
}

// readRestoreAt is readRestore below the pinned owner workspace.
func readRestoreAt(ws *os.File) (snapshotRestoreRecord, error) {
	var r snapshotRestoreRecord
	raw, e := readJournalModeAt(ws, "restore.json", true)
	if e != nil {
		return r, e
	}
	if decode(raw, &r) != nil || !r.valid() {
		return r, ErrRecoveryRequired
	}
	return r, nil
}

// snapshotWriteAt is snapshotWrite below the directory descriptor dir: an
// existing record must be the same value, a missing one is created with
// O_EXCL there.
func snapshotWriteAt(dir *os.File, name string, v any) error {
	raw, e := readJournalModeAt(dir, name, true)
	if e == nil {
		if !snapshotEqual(raw, v) {
			return ErrProfileConflict
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	return writeExclusiveAt(dir, name, v)
}
