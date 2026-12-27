//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// Verify the duplicate itself. Reacquiring a lock now could hide a gap
// between preparation and transfer. An unrelated open of the same inode
// does not carry the original flock.
func damageLockHeld(lock *os.File) bool {
	defer runtime.KeepAlive(lock)
	fd := int(lock.Fd())
	const mask = unix.STATX_MNT_ID | unix.STATX_INO
	var lease unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &lease) != nil || lease.Mask&mask != mask {
		return false
	}
	proc, err := unix.Open("/proc", unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_PATH, 0)
	if err != nil {
		return false
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	pid := os.Getpid()
	name := strconv.Itoa(pid) + "/fdinfo/" + strconv.Itoa(fd)
	info, err := unix.Openat2(proc, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: journalResolve | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(info), "recovery workspace lock")
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, fleetInfoLimit+1))
	return err == nil && fleetHolderInfo(raw, pid, lease.Mnt_id, lease.Ino, lease.Dev_major, lease.Dev_minor)
}

func (f *PersistentFleet) holdDamageAttempt(ctx context.Context, source, id string, root, lock *os.File) (*damageAttempt, error) {
	if root == nil || lock == nil || source == id || !operationPattern.MatchString(source) || !operationPattern.MatchString(id) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	held, err := pinPersistentWorkspace(lock, root.Name())
	if err != nil {
		return nil, err
	}
	var a *damageAttempt
	err = f.withDamageFleetLock(func() error {
		if f.closed || f.ctx.Err() != nil || f.checkpointActivities[source] == nil || f.checkpointActivities[id] != nil || f.managers[id] != nil || f.damageAttempts[id] != nil {
			return ErrBusy
		}
		st, e := journalStat(held)
		if e != nil || !journalPrivateDirectory(st) || !sameColdDirectory(int(held.Fd()), int(root.Fd())) || !damageLockHeld(held) {
			return ErrRecoveryRequired
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f.acquireRuntime(); err != nil {
			return err
		}
		if f.damageAttempts == nil {
			f.damageAttempts = make(map[string]*damageAttempt)
		}
		a = &damageAttempt{source: source, lock: held}
		f.damageAttempts[id] = a
		return nil
	})
	if err != nil {
		held.Close()
		return nil, err
	}
	return a, nil
}

// Generic Stop would also tear down retained resources. Close only
// the borrowed process handles and the session's jail descriptor.
type heldDamageProcess struct{ *persistentSession }

func (p heldDamageProcess) stopOwnedProcess() error {
	s := p.persistentSession
	if err := s.stopOwnedProcess(); err != nil {
		return err
	}
	if s.jailfd >= 0 {
		unix.Close(s.jailfd)
		s.jailfd = -1
	}
	return nil
}
