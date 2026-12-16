package hostruntime

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Private metadata comparison under m.mu and the original workspace lock.
// Keep the first observation through verification. It cannot establish
// launcher provenance or authorize the retry by itself.
type stopOwnerPin struct {
	attempt               *stopVerificationAttempt
	prepared              PersistentOwnership
	jailfd                int
	workspace, work, jail unix.Stat_t
	disks                 [2]unix.Stat_t
}

func (a *stopVerificationAttempt) pinOwnerLocked() (*stopOwnerPin, error) {
	pin, err := a.observeOwnerLocked()
	if err != nil || pin.recheckLocked() != nil {
		return nil, ErrRecoveryRequired
	}
	return pin, nil
}

func (p *stopOwnerPin) recheckLocked() error {
	if p == nil {
		return ErrRecoveryRequired
	}
	next, err := p.attempt.observeOwnerLocked()
	if err != nil || p.prepared != next.prepared || p.jailfd != next.jailfd ||
		!inventorySameStat(p.workspace, next.workspace) || !inventorySameStat(p.work, next.work) ||
		!inventorySameStat(p.jail, next.jail) || !inventorySameStat(p.disks[0], next.disks[0]) ||
		!inventorySameStat(p.disks[1], next.disks[1]) {
		return ErrRecoveryRequired
	}
	return nil
}

func (a *stopVerificationAttempt) observeOwnerLocked() (*stopOwnerPin, error) {
	if a == nil || os.Geteuid() != 0 || !a.session.verificationOwner(a.manager) || a.session.verification != a || a.lock != a.manager.lock {
		return nil, ErrRecoveryRequired
	}
	m, s := a.manager, a.session
	o := s.ownership
	shape := s.p.RuntimeShape()
	binding, err := stopVerificationBinding(m.active, a.proof)
	if err != nil || binding != a.binding || o.Validate() != nil || o.OperationID != s.id ||
		o.CommandSHA256 != a.request.CommandSHA256 || s.id != a.request.OperationID ||
		o.ProfileSHA256 != m.active.ProfileSHA256 || o.ProfileSHA256 != profileHash(m.p) || o.ProfileSHA256 != profileHash(s.p) ||
		!validRuntimeProfile(s.p.RuntimeProfile, s.p.RuntimeProfileSHA256) || !sameRuntimeProfile(s.p.RuntimeProfile, m.active.RuntimeProfile) ||
		!shape.Valid() || o.RuntimeProfileSHA256 != shape.SHA256() || o.RootSize > (shape.DiskMiB<<20)-o.DataSize ||
		o.RuntimeUID != s.p.UID || o.RuntimeGID != s.p.GID || o.RuntimeUID != m.active.Evidence.RuntimeUID ||
		o.NetworkMode != persistentNetworkMode(s.p) || o.NetworkMode != m.active.NetworkMode ||
		s.work != filepath.Join(m.p.Workspace, "persistent-disks", s.id) ||
		s.jail != filepath.Join(s.work, "jails", "firecracker", s.id, "root") {
		return nil, ErrRecoveryRequired
	}
	root, err := pinPersistentWorkspace(a.lock, m.p.Workspace)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	p := &stopOwnerPin{attempt: a, prepared: o, jailfd: s.jailfd}
	p.workspace, err = journalStat(root)
	if err != nil || p.workspace.Mode&07777 != 0700 {
		return nil, ErrRecoveryRequired
	}
	// Check the workspace name for drift, never use it to locate the disks.
	named, err := openOwnershipPath(m.p.Workspace, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	_, st, err := ownershipObjectFD(named)
	unix.Close(named)
	if err != nil || !inventorySameStat(st, p.workspace) {
		return nil, ErrRecoveryRequired
	}
	work, err := deleteOpen(int(root.Fd()), "persistent-disks/"+s.id)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer unix.Close(work)
	id, st, err := ownershipObjectFD(work)
	if err != nil || id != o.Work || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Mode&07777 != 0700 {
		return nil, ErrRecoveryRequired
	}
	p.work = st
	jail, err := deleteOpen(work, "jails/firecracker/"+s.id+"/root")
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer unix.Close(jail)
	id, st, err = ownershipObjectFD(jail)
	jailOwner := (st.Uid == 0 && st.Gid == uint32(os.Getegid())) || (st.Uid == o.RuntimeUID && st.Gid == o.RuntimeGID)
	if err != nil || id != o.Jail || !jailOwner || st.Mode&07022 != 0 {
		return nil, ErrRecoveryRequired
	}
	p.jail = st
	id, st, err = ownershipObjectFD(s.jailfd)
	if err != nil || id != o.Jail || !inventorySameStat(st, p.jail) {
		return nil, ErrRecoveryRequired
	}
	for i, item := range []struct {
		name string
		id   ObjectIdentity
		size int64
	}{
		{"root.ext4", o.RootDisk, o.RootSize}, {"data.ext4", o.DataDisk, o.DataSize},
	} {
		// O_PATH avoids I/O even when an entry was replaced with a device or FIFO.
		fd, err := unix.Openat2(jail, item.name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		id, st, err = ownershipObjectFD(fd)
		unix.Close(fd)
		if err != nil || id != item.id || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 ||
			st.Uid != o.RuntimeUID || st.Gid != o.RuntimeGID || st.Nlink != 1 || st.Size != item.size {
			return nil, ErrRecoveryRequired
		}
		p.disks[i] = st
	}
	return p, nil
}
