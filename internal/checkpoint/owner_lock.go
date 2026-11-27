package checkpoint

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ErrOwnerLock reports a checkpoint store mutation attempted without proof that
// the caller holds the owner workspace lock.
var ErrOwnerLock = errors.New("checkpoint store mutation requires the held owner workspace lock")

// OwnerLock is the capability every mutating Store method requires (CKP-16).
// Only ProveOwnerLock constructs a usable value, and only from an open
// directory handle whose own open file description holds an exclusive flock(2).
// The zero value is refused. Open binds the token to the store and refuses it
// unless the locked directory is the store root's parent, the owner workspace.
// Every mutation re-proves the token under the store lock, so a store that
// outlives its owner lock (released, closed or replaced) cannot write.
//
// The token proves the lock through the kernel, not through the caller: a
// handle that merely names the workspace, holds a shared lock, or lost its
// exclusive lock is refused. It does not apply the reboot recovery fence;
// hostruntime acquires the owner lock only through persistentProfileLock, which
// applies the fence, and the module-wide lock guard enforces that.
type OwnerLock struct {
	file *os.File
	dev  uint64
	ino  uint64
	// unchecked is a package-test-only token for store tests that run without
	// an owner workspace. It is honoured only while ownerLockTestMode is set,
	// which only this package's _test.go files do.
	unchecked bool
}

// ownerLockTestMode is test-only. It is false in production and is never
// configured from the environment or any public API.
var ownerLockTestMode bool

// ProveOwnerLock returns the capability for f, the owner workspace lock handle.
// It fails unless f is an open directory whose open file description holds an
// exclusive flock(2) at the time of the call.
func ProveOwnerLock(f *os.File) (OwnerLock, error) {
	if f == nil {
		return OwnerLock{}, ErrOwnerLock
	}
	dev, ino, e := heldOwnerLock(f)
	if e != nil {
		return OwnerLock{}, e
	}
	return OwnerLock{file: f, dev: dev, ino: ino}, nil
}

// heldOwnerLock reports the identity of the directory f names, provided that
// f's own open file description holds an exclusive flock on it now.
func heldOwnerLock(f *os.File) (dev, ino uint64, err error) {
	raw, e := f.SyscallConn()
	if e != nil {
		return 0, 0, ErrOwnerLock
	}
	err = ErrOwnerLock
	if e = raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		if unix.Fstat(int(fd), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return
		}
		if !exclusiveFlockHeld(int(fd), uint64(st.Ino)) {
			return
		}
		dev, ino, err = uint64(st.Dev), uint64(st.Ino), nil
	}); e != nil {
		return 0, 0, ErrOwnerLock
	}
	return dev, ino, err
}

// verify proves the token is still held and names the directory identified by
// parentDev/parentIno (the store root's parent).
func (l OwnerLock) verify(parentDev, parentIno uint64) error {
	if l.unchecked && l.file == nil {
		if ownerLockTestMode {
			return nil
		}
		return ErrOwnerLock
	}
	if l.file == nil {
		return ErrOwnerLock
	}
	dev, ino, e := heldOwnerLock(l.file)
	if e != nil {
		return e
	}
	if dev != l.dev || ino != l.ino || dev != parentDev || ino != parentIno {
		return ErrOwnerLock
	}
	return nil
}
