package hostruntime

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// durableOp names one filesystem mutation or durability barrier at a
// hostruntime journal boundary (ownership transfer: transition, resume,
// ordinary resume, cold recovery, disposal, ownership and reboot journals). It
// exists only so tests can kill the process at an exact operation, inject I/O
// errors (EIO/ENOSPC) and record crash-consistency traces for simulated power
// loss. Production never sets durableHook; every wrapper below then performs
// exactly the original system call and nothing else.
//
// This mirrors internal/checkpoint/durable.go. The two hooks are independent:
// checkpoint-store mutations made through checkpoint.Store are not reported
// here.
type durableOp struct {
	Kind  string // create, write, truncate, fsync, dirfsync, rename, link, unlink, mkdir, rmdir
	Label string // stable boundary label
	FD    int    // file (write/fsync/truncate) or directory (dirfsync) descriptor; -1 otherwise
	Done  bool   // false before the operation runs, true after it ran
	Err   error  // the operation's own result when Done
}

// durableHook is test-only filesystem fault injection. It is nil in production
// and is never configured from the environment or any public API. A non-nil
// result before the operation suppresses it; a non-nil result after the
// operation replaces its result (an ambiguous commit).
var durableHook func(durableOp) error

func durable(op durableOp, run func() error) error {
	if e := durableHook(op); e != nil {
		return e
	}
	op.Done, op.Err = true, run()
	if e := durableHook(op); e != nil {
		return e
	}
	return op.Err
}

// durableSyncFile fsyncs a file's data.
func durableSyncFile(f *os.File, label string) error {
	if durableHook == nil {
		return f.Sync()
	}
	return durable(durableOp{Kind: "fsync", Label: label, FD: int(f.Fd())}, f.Sync)
}

// durableSyncDir fsyncs a directory descriptor (its listing).
func durableSyncDir(fd int, label string) error {
	if durableHook == nil {
		return unix.Fsync(fd)
	}
	return durable(durableOp{Kind: "dirfsync", Label: label, FD: fd}, func() error { return unix.Fsync(fd) })
}

// durableSyncDirFile fsyncs an open *os.File that names a directory.
func durableSyncDirFile(f *os.File, label string) error {
	if durableHook == nil {
		return f.Sync()
	}
	return durable(durableOp{Kind: "dirfsync", Label: label, FD: int(f.Fd())}, f.Sync)
}

// durableNamespace wraps create (O_CREAT|O_EXCL), rename, link, unlink, mkdir
// and rmdir.
func durableNamespace(kind, label string, run func() error) error {
	if durableHook == nil {
		return run()
	}
	return durable(durableOp{Kind: kind, Label: label, FD: -1}, run)
}

// durableTruncate wraps ftruncate on an open file.
func durableTruncate(f *os.File, size int64, label string) error {
	if durableHook == nil {
		return f.Truncate(size)
	}
	return durable(durableOp{Kind: "truncate", Label: label, FD: int(f.Fd())}, func() error { return f.Truncate(size) })
}

// durableWriter returns f itself unless a test hook is installed.
func durableWriter(f *os.File, label string) io.Writer {
	if durableHook == nil {
		return f
	}
	return hookedWriter{f, label}
}

// durableWriteAt is f.WriteAt unless a test hook is installed.
func durableWriteAt(f *os.File, b []byte, off int64, label string) (int, error) {
	if durableHook == nil {
		return f.WriteAt(b, off)
	}
	var n int
	err := durable(durableOp{Kind: "write", Label: label, FD: int(f.Fd())}, func() error {
		var e error
		n, e = f.WriteAt(b, off)
		return e
	})
	return n, err
}

type hookedWriter struct {
	f     *os.File
	label string
}

func (w hookedWriter) Write(b []byte) (n int, err error) {
	err = durable(durableOp{Kind: "write", Label: w.label, FD: int(w.f.Fd())}, func() error {
		var e error
		n, e = w.f.Write(b)
		return e
	})
	return n, err
}

func unlinkKind(flags int) string {
	if flags&unix.AT_REMOVEDIR != 0 {
		return "rmdir"
	}
	return "unlink"
}

// durableSyncFD fsyncs a descriptor that may name a file or a directory (tree
// walks that pin both).
func durableSyncFD(fd int, label string) error {
	if durableHook == nil {
		return unix.Fsync(fd)
	}
	kind := "fsync"
	var st unix.Stat_t
	if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
		kind = "dirfsync"
	}
	return durable(durableOp{Kind: kind, Label: label, FD: fd}, func() error { return unix.Fsync(fd) })
}
