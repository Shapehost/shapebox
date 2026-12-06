//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"golang.org/x/sys/unix"
)

// removeSuspendResidue removes, by identity, every RAM copy a failed suspend
// left (§4.3 step 5): the two jail snapshot outputs of checkpoint c (in the
// open jail root jailfd) and the four fixed capture artifacts in
// checkpoint-captures/<id>/, then that directory. Each present object must
// be a regular file with the observed device, inode and size, nlink 1 and its
// expected owner; no other name is ever removed. A missing observed object is
// accepted only when replay is set (an earlier attempt of this abort's intent
// may have removed it); otherwise it refuses. removed runs after each unlink
// (a test boundary).
func removeSuspendResidue(p Profile, c SuspendCommand, jailfd int, observed []SuspendResidueObject, replay bool, removed func(string) error) error {
	want := map[string]SuspendResidueObject{}
	for _, o := range observed {
		want[o.Name] = o
	}
	remove := func(dir int, prefix, name string, uid uint32, gid *uint32) error {
		o, seen := want[prefix+name]
		var st unix.Stat_t
		e := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(e, unix.ENOENT) {
			if seen && !replay {
				return ErrSuspendAbortObservationStale
			}
			return nil
		}
		if e != nil {
			return e
		}
		if !seen || st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != o.Device || st.Ino != o.Inode || st.Nlink != 1 || st.Size != o.Bytes || st.Uid != uid || (gid != nil && st.Gid != *gid) {
			return ErrRecoveryRequired
		}
		if e = unix.Unlinkat(dir, name, 0); e != nil {
			return e
		}
		return removed(prefix + name)
	}
	jailNames := []string{"checkpoint-" + c.CheckpointID + "-memory.bin", "checkpoint-" + c.CheckpointID + "-state.bin"}
	if jailfd >= 0 {
		gid := p.GID
		for _, name := range jailNames {
			if e := remove(jailfd, "jail/", name, p.UID, &gid); e != nil {
				return e
			}
		}
		if e := unix.Fsync(jailfd); e != nil {
			return e
		}
	} else {
		for _, name := range jailNames {
			if _, seen := want["jail/"+name]; seen {
				// The observation named a jail output this session cannot reach.
				return ErrRecoveryRequired
			}
		}
	}
	parentPath := filepath.Join(p.Workspace, "checkpoint-captures")
	parent, e := unix.Open(parentPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	captureObserved := false
	for name := range want {
		if strings.HasPrefix(name, "capture/") {
			captureObserved = true
		}
	}
	if errors.Is(e, unix.ENOENT) {
		if captureObserved && !replay {
			return ErrSuspendAbortObservationStale
		}
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	if e = trusted(parentPath, true); e != nil {
		return e
	}
	dir, e := unix.Openat(parent, c.CheckpointID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(e, unix.ENOENT) {
		if captureObserved && !replay {
			return ErrSuspendAbortObservationStale
		}
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if e = unix.Fstat(dir, &st); e != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return ErrRecoveryRequired
	}
	for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		if e = remove(dir, "capture/", name, uint32(os.Geteuid()), nil); e != nil {
			return e
		}
	}
	if e = unix.Fsync(dir); e != nil {
		return e
	}
	// Only the empty directory goes: anything else in it was never residue.
	left, e := readDirNames(dir, 16)
	if e != nil || len(left) != 0 {
		return ErrRecoveryRequired
	}
	if e = unix.Unlinkat(parent, c.CheckpointID, unix.AT_REMOVEDIR); e != nil {
		return e
	}
	return unix.Fsync(parent)
}

// suspendPublicationTrace reads the store's publication trace of checkpoint id
// without the store lock or the orphan sweep (S0's reader).
func suspendPublicationTrace(ctx context.Context, p Profile, id string) (checkpoint.PublicationTrace, error) {
	var z checkpoint.PublicationTrace
	root := filepath.Join(p.Workspace, "checkpoint-artifacts")
	if _, e := os.Lstat(root); errors.Is(e, os.ErrNotExist) {
		return z, nil
	} else if e != nil {
		return z, e
	}
	store, e := checkpoint.OpenReader(root)
	if e != nil {
		return z, e
	}
	defer store.Close()
	return store.PublicationTrace(ctx, id)
}

func (s *persistentSession) suspendAbortVMState(ctx context.Context) (string, error) {
	if s.stopped || s.pidfd < 0 {
		return "", ErrSuspendAbortOwnerLost
	}
	if n, e := unix.Poll([]unix.PollFd{{Fd: int32(s.pidfd), Events: unix.POLLIN}}, 0); e != nil || n != 0 {
		return "", ErrSuspendAbortOwnerLost
	}
	call, cancel := context.WithTimeout(ctx, suspendRecoveryInspectBound)
	defer cancel()
	v, e := s.client.Inspect(call)
	if e != nil {
		return "", ErrSuspendRecoveryUndecided
	}
	if v.VMMVersion != "1.16.0" || (v.State != "Running" && v.State != "Paused") {
		return "", ErrRecoveryRequired
	}
	return v.State, nil
}

func (s *persistentSession) suspendAbortResume(ctx context.Context) error {
	if s.stopped || s.pidfd < 0 {
		return ErrSuspendAbortOwnerLost
	}
	call, cancel := context.WithTimeout(ctx, suspendRecoveryInspectBound)
	defer cancel()
	return s.client.Resume(call)
}

func (s *persistentSession) suspendAbortRunning(ctx context.Context) (checkpoint.RuntimeIdentity, error) {
	call, cancel := context.WithTimeout(ctx, suspendRecoveryInspectBound)
	defer cancel()
	if _, e := s.Inspect(call); e != nil {
		return checkpoint.RuntimeIdentity{}, e
	}
	return s.CheckpointRuntimeIdentity(ctx)
}

func (s *persistentSession) suspendAbortClockSync(ctx context.Context) error {
	return checkpointSyncClock(ctx, func(c context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
		return guestRequest(c, s.vsock, q)
	}, time.Now)
}
