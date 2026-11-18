package checkpoint

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// durableOp names one filesystem mutation or durability barrier performed at
// a checkpoint-store durable boundary. It exists only so tests can inject I/O
// errors (EIO/ENOSPC) and record crash-consistency traces for simulated power
// loss. Production never sets durableHook; every wrapper below then performs
// exactly the original system call and nothing else.
type durableOp struct {
	Kind  string // write, fsync, dirfsync, rename, link, unlink, mkdir, rmdir
	Label string // stable boundary label
	FD    int    // file (write/fsync) or directory (dirfsync) descriptor; -1 otherwise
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

func syncFile(f *os.File, label string) error {
	if durableHook == nil {
		return f.Sync()
	}
	return durable(durableOp{Kind: "fsync", Label: label, FD: int(f.Fd())}, f.Sync)
}

func syncDir(fd int, label string) error {
	if durableHook == nil {
		return unix.Fsync(fd)
	}
	return durable(durableOp{Kind: "dirfsync", Label: label, FD: fd}, func() error { return unix.Fsync(fd) })
}

// namespaceOp wraps rename, link, unlink, mkdir and rmdir.
func namespaceOp(kind, label string, run func() error) error {
	if durableHook == nil {
		return run()
	}
	return durable(durableOp{Kind: kind, Label: label, FD: -1}, run)
}

// durableWriter returns f itself unless a test hook is installed.
func durableWriter(f *os.File, label string) io.Writer {
	if durableHook == nil {
		return f
	}
	return hookedWriter{f, label}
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
