//go:build linux

package hostruntime

// SEC-90 slice 5d: the tenant network prune and its tombstones held by
// descriptor.
//
// The prune (pruneTenantNetworkHistoryLocked) opened the shared pool by path
// twice and compared the two, opened each owner workspace and its tombstone
// directory by path (openQualificationHistoryDir, then
// sameQualificationHistoryDir), listed, read and fsynced the tombstones by
// path (readTombstones), listed the owner's restart and recovery journals by
// path, and read the stopped records that authorize a removal by path. The
// recovery's tombstone read (readTenantNetworkTombstone) and the setup
// guard (tenantNetworkTombstoned) checked and read by path too. After an
// exchange of a directory with a symlink between the check and the open
// (renameat2 RENAME_EXCHANGE), the prune would trust, and publish a
// tombstone into, a directory other than the one it checked.
//
// The prune now reads and edits the pool below one descriptor opened beneath
// the pinned network workspace (openQualificationHistoryPool, as the
// qualification history prune does), pins each owner workspace once from
// the owner lock it holds (pinPersistentWorkspace), and opens every owner
// directory it reads or writes below that pin with openat2 (no symlink or
// magic link in any component, never above the workspace): the tombstone
// directory (created with mkdirat), the lifecycle journal, and the restart
// and recovery journals. Each is checked on its descriptor as the path form
// checked it; the tombstones are created (O_TMPFILE and linkat), listed,
// read and fsynced below the tombstone descriptor. The two readers pin the
// workspace they are given without following a final symlink and open each
// directory below it. There is no path fallback: without openat2 they
// refuse.
//
// Crash consistency is unchanged: the same records are written, linked,
// read, fsynced and unlinked, and the same directories fsynced, in the same
// order and with the same durability labels.

import (
	"os"

	"golang.org/x/sys/unix"
)

// tenantNetworkRestartsName and tenantNetworkRecoveryName are the owner
// journals the prune lists for its D4 fence and its open recoveries.
const (
	tenantNetworkRestartsName = "persistent-restarts"
	tenantNetworkRecoveryName = "persistent-recovery"
)

// openTenantOwnerDir opens the directory name below the pinned root,
// without the checks a journal of the prune's own makes: the path form
// listed the restart and recovery journals, and the setup guard walked the
// fleet, with none. A missing directory is returned as is (os.IsNotExist);
// a symlink or another object is ErrRecoveryRequired. persistentJournalOpenedHook
// sees the descriptor.
func openTenantOwnerDir(root *os.File, name string) (*os.File, error) {
	d, e := openJournalBeneath(root, name)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	if persistentJournalOpenedHook != nil {
		persistentJournalOpenedHook(d)
	}
	return d, nil
}

// openTenantTombstones opens the owner's tombstone directory below the
// pinned owner workspace and checks it on its descriptor as the prune
// checked it by path (openQualificationHistoryDir): a directory of the
// helper's user with exactly mode 0700. A missing directory is returned as
// is (os.IsNotExist); a symlink, another object or a failing directory is
// ErrRecoveryRequired.
func openTenantTombstones(ws *os.File) (*os.File, error) {
	d, e := openTenantOwnerDir(ws, tenantNetworkReleasedFamily)
	if e != nil {
		return nil, e
	}
	st, e := journalStat(d)
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o7777 != 0o700 || st.Uid != uint32(os.Geteuid()) {
		d.Close()
		return nil, ErrRecoveryRequired
	}
	return d, nil
}

// pinTenantWorkspace pins the workspace a tombstone reader is given without
// following a final symlink and without the checks the path form did not
// make. A missing workspace is returned as is (os.IsNotExist); a workspace
// that is a symlink or not a directory is ErrRecoveryRequired.
// persistentJournalOpenedHook sees the descriptor.
func pinTenantWorkspace(workspace string) (*os.File, error) {
	r, e := openJournalRoot(workspace)
	if journalLinkRefused(e) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	if persistentJournalOpenedHook != nil {
		persistentJournalOpenedHook(r)
	}
	return r, nil
}

// tenantOwnerDirEmpty reports whether the owner journal name below the
// pinned owner workspace is missing or empty (the D4 restart fence).
func tenantOwnerDirEmpty(ws *os.File, name string) (bool, error) {
	d, e := openTenantOwnerDir(ws, name)
	if os.IsNotExist(e) {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	defer d.Close()
	names, e := listJournalAt(d, 1)
	if e != nil {
		return false, e
	}
	return len(names) == 0, nil
}
