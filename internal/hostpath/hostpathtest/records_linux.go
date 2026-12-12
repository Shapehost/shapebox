//go:build linux

package hostpathtest

// SEC-65 runtime hostile record cases. RunRecords gives each Reader a full,
// valid state tree built by the product's own writers (Build); the control
// read must succeed. Every case then rebuilds that tree, replaces the record
// the reader opens (or one of its ancestor directories below the root, or
// the root itself) with a hostile object and calls the reader the way the
// product does:
//
//   - a symlink to a byte-identical record beside the root, at the record
//     and at every ancestor directory below the root (the copy is moved into
//     the watched sentinel tree, so following the link is seen);
//   - the root itself replaced by a symlink to a copy (a foreign root);
//   - a hard link to a byte-identical copy owned by another user, and, for
//     readers that refuse a second link (Nlink), one owned by the reader;
//   - a FIFO, character device, socket or directory in place of the record;
//   - an oversized record (the valid JSON padded with whitespace, which a
//     decoder would accept), a wrong mode and a wrong owner;
//   - a race that atomically exchanges the record with a symlink to the copy,
//     or with a FIFO, while the reader is called repeatedly (a check by path
//     followed by an open by path loses this race).
//
// Every case requires the reader's typed refusal (no static hostile case is
// accepted; a raced call may succeed only on the genuine record), no event in
// the sentinel tree (inotify: no open or read of attacker content), no change
// below the layout base other than the planted object (no write outside the
// root), and that no call blocks (a FIFO opened without O_NONBLOCK hangs).

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Record is one reader over a valid state tree below Root.
type Record struct {
	// Root is the reader's state root; its parent becomes the layout base,
	// so the sentinel tree is a sibling on the same filesystem.
	Root string
	// Target is the record file the reader opens.
	Target string
	// Read calls the reader the way the product does; it must succeed on
	// the genuine tree and return an error otherwise.
	Read func() error
	// Refused reports whether err is the reader's typed refusal.
	Refused func(error) bool
	// Nlink is set when the reader refuses a record with a second link.
	Nlink bool
	// Writes is set when Read is a writer (SEC-90): it legitimately changes
	// the genuine tree, so RunAncestorRaces checks only that the sentinel
	// tree, which holds the faithful copy, was neither touched nor changed.
	Writes bool
	// Base, when set, is the layout base instead of Root's parent (SEC-90
	// slice 5d: a fleet owner's workspace is a child of the fleet directory,
	// whose listing refuses any other entry). It must be an existing
	// directory on Root's filesystem that no reader lists.
	Base string
}

// Reader names a reader and builds its tree.
type Reader struct {
	Name string
	// NeedsRoot is set when the reader requires root-owned ancestors.
	NeedsRoot bool
	Build     func(t *testing.T) Record
}

// NewRoot makes an empty private state root in a fresh private directory.
//
// Readers that require root-owned ancestors (NeedsRoot) refuse a root below
// a group- or other-writable or non-root directory, such as a container's
// mode-01777 /tmp. A root run whose t.TempDir() has such an ancestor
// therefore builds the root in a private directory under the home directory
// instead (/root, the parent the protected checkpoint fixtures use), so the
// control read and every hostile case test the reader, not the runner's
// TMPDIR.
func NewRoot(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if os.Geteuid() == 0 && !rootProtected(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		if base, err = os.MkdirTemp(home, ".hostpathtest-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(base) })
	}
	root := filepath.Join(base, "state")
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

// rootProtected reports whether dir and every ancestor is a root-owned
// directory that is neither a symlink nor group- or other-writable.
func rootProtected(dir string) bool {
	for p := dir; ; p = filepath.Dir(p) {
		s, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || !s.IsDir() || s.Mode().Perm()&0o022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}

// KernelRefusal reports the kernel's refusals a reader returns unchanged: a
// symlink refused by O_NOFOLLOW or RESOLVE_NO_SYMLINKS (ELOOP), a component
// that is no longer a directory (ENOTDIR), a record missing after a moved
// directory (ENOENT), a socket opened by path (ENXIO), a device the
// container's device cgroup refuses to open (EPERM, EACCES; on a host the
// open succeeds and the descriptor's type check refuses it), and openat2's
// RESOLVE_BENEATH refusal when a concurrent rename may have moved the
// lookup out of its starting directory (EXDEV, EAGAIN; SEC-82 races).
func KernelRefusal(err error) bool {
	for _, want := range []error{syscall.ELOOP, syscall.ENOTDIR, os.ErrNotExist, syscall.ENXIO, syscall.EPERM, syscall.EACCES, syscall.EXDEV, syscall.EAGAIN} {
		if errors.Is(err, want) {
			return true
		}
	}
	return false
}

type recordCase struct {
	name string
	// root marks a case that needs root (mknod, chown).
	root  bool
	plant func(t *testing.T, l *Layout, fx Record)
	// race replaces the single call by a repeated call under an exchange.
	race func(t *testing.T, l *Layout, fx Record) string
}

const callTimeout = 10 * time.Second

// call runs read with a deadline. A call that blocks is reported, and
// any FIFO at paths is opened for writing so the blocked reader returns.
func call(read func() error, fifos ...string) (error, bool) {
	done := make(chan error, 1)
	go func() { done <- read() }()
	select {
	case err := <-done:
		return err, false
	case <-time.After(callTimeout):
		for i := 0; i < 50; i++ {
			for _, p := range fifos {
				if fd, e := unix.Open(p, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); e == nil {
					unix.Close(fd)
				}
			}
			select {
			case <-done:
				return nil, true
			case <-time.After(100 * time.Millisecond):
			}
		}
		return nil, true
	}
}

// attacker copies the record beside the root (byte-identical, so a
// reader that follows a link to it would accept it).
func attacker(t *testing.T, l *Layout, fx Record) string {
	t.Helper()
	b, err := os.ReadFile(fx.Target)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(l.Outside, "s65-"+filepath.Base(fx.Target))
	if err = os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func replace(t *testing.T, target string, make func(string) error) {
	t.Helper()
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := make(target); err != nil {
		t.Fatal(err)
	}
}

// ancestors lists the directories strictly below root that contain
// target, outermost first.
func ancestors(root, target string) []string {
	var out []string
	for d := filepath.Dir(target); d != root && strings.HasPrefix(d, root+string(filepath.Separator)); d = filepath.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

// socket binds a listening socket at target through the parent's
// descriptor (state paths can exceed sun_path).
func socket(t *testing.T, target string) error {
	dir, err := unix.Open(filepath.Dir(target), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: "/proc/self/fd/" + strconv.Itoa(dir) + "/" + filepath.Base(target)}); err != nil {
		return err
	}
	if err = unix.Listen(fd, 1); err != nil {
		return err
	}
	return os.Chmod(target, 0o600)
}

// exchange atomically swaps the record with alt while the reader is called
// repeatedly, and restores the tree. It returns a failure description.
func exchange(t *testing.T, fx Record, alt string, fifos ...string) string {
	t.Helper()
	return exchangeAt(t, fx, fx.Target, alt, fifos...)
}

// exchangeAt is exchange for any path of the tree: the record, one of its
// ancestor directories or the root.
func exchangeAt(t *testing.T, fx Record, target, alt string, fifos ...string) string {
	t.Helper()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var swaps int
	var swapErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := unix.Renameat2(unix.AT_FDCWD, target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
				swapErr = err
				return
			}
			swaps++
		}
	}()
	var calls, accepted, refused int
	var bad []string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && len(bad) == 0; {
		err, hung := call(fx.Read, append([]string{fx.Target, target, alt}, fifos...)...)
		calls++
		switch {
		case hung:
			bad = append(bad, "call blocked")
		case err == nil:
			accepted++
		case fx.Refused(err):
			refused++
		default:
			bad = append(bad, fmt.Sprintf("untyped refusal %v", err))
		}
	}
	close(stop)
	wg.Wait()
	if swapErr != nil {
		t.Fatalf("exchange: %v", swapErr)
	}
	if swaps%2 == 1 {
		if err := unix.Renameat2(unix.AT_FDCWD, target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("race: %d calls (%d accepted, %d refused) over %d exchanges", calls, accepted, refused, swaps)
	if swaps < calls {
		t.Logf("race: fewer exchanges than calls; the window was exercised weakly")
	}
	return strings.Join(bad, "; ")
}

func recordCases(t *testing.T, fx Record) []recordCase {
	cases := []recordCase{
		{name: "symlink-record", plant: func(t *testing.T, l *Layout, fx Record) {
			copy := attacker(t, l, fx)
			replace(t, fx.Target, func(p string) error { return os.Symlink(copy, p) })
		}},
		{name: "foreign-root", plant: func(t *testing.T, l *Layout, fx Record) {
			moved := filepath.Join(l.Outside, "s65-root")
			if err := os.Rename(fx.Root, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, fx.Root); err != nil {
				t.Fatal(err)
			}
		}},
		// A hard link to a byte-identical copy owned by another user: the
		// only hard link an attacker could leave (protected_hardlinks and
		// the private directory keep the helper's own inodes out of reach).
		{name: "hardlink-foreign-owner", root: true, plant: func(t *testing.T, l *Layout, fx Record) {
			copy := attacker(t, l, fx)
			if err := os.Lchown(copy, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			replace(t, fx.Target, func(p string) error { return os.Link(copy, p) })
		}},
		{name: "fifo", plant: func(t *testing.T, l *Layout, fx Record) {
			replace(t, fx.Target, func(p string) error { return unix.Mkfifo(p, 0o600) })
		}},
		{name: "device", root: true, plant: func(t *testing.T, l *Layout, fx Record) {
			replace(t, fx.Target, func(p string) error { return unix.Mknod(p, unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))) })
		}},
		{name: "socket", plant: func(t *testing.T, l *Layout, fx Record) {
			replace(t, fx.Target, func(p string) error { return socket(t, p) })
		}},
		{name: "directory", plant: func(t *testing.T, l *Layout, fx Record) {
			replace(t, fx.Target, func(p string) error { return os.Mkdir(p, 0o700) })
		}},
		{name: "oversized", plant: func(t *testing.T, l *Layout, fx Record) {
			b, err := os.ReadFile(fx.Target)
			if err != nil {
				t.Fatal(err)
			}
			b = append(b, bytes.Repeat([]byte(" "), 1<<20)...)
			if err = os.WriteFile(fx.Target, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "mode-0640", plant: func(t *testing.T, l *Layout, fx Record) {
			if err := os.Chmod(fx.Target, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "foreign-owner", root: true, plant: func(t *testing.T, l *Layout, fx Record) {
			if err := os.Lchown(fx.Target, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "race-symlink", race: func(t *testing.T, l *Layout, fx Record) string {
			copy := attacker(t, l, fx)
			swap := filepath.Join(l.Base, "swap")
			if err := os.Mkdir(swap, 0o700); err != nil {
				t.Fatal(err)
			}
			alt := filepath.Join(swap, "alt")
			if err := os.Symlink(copy, alt); err != nil {
				t.Fatal(err)
			}
			l.Arm(t)
			return exchange(t, fx, alt)
		}},
		{name: "race-fifo", race: func(t *testing.T, l *Layout, fx Record) string {
			swap := filepath.Join(l.Base, "swap")
			if err := os.Mkdir(swap, 0o700); err != nil {
				t.Fatal(err)
			}
			alt := filepath.Join(swap, "alt")
			if err := unix.Mkfifo(alt, 0o600); err != nil {
				t.Fatal(err)
			}
			l.Arm(t)
			return exchange(t, fx, alt)
		}},
	}
	if fx.Nlink {
		cases = append(cases, recordCase{name: "hardlink-own-copy", plant: func(t *testing.T, l *Layout, fx Record) {
			copy := attacker(t, l, fx)
			replace(t, fx.Target, func(p string) error { return os.Link(copy, p) })
		}})
	}
	for i, a := range ancestors(fx.Root, fx.Target) {
		rel, _ := filepath.Rel(fx.Root, a)
		cases = append(cases, recordCase{name: fmt.Sprintf("symlink-ancestor-%d-%s", i, filepath.Base(a)), plant: func(t *testing.T, l *Layout, fx Record) {
			d := filepath.Join(fx.Root, rel)
			// One ancestor is moved per case, so one name suffices.
			moved := filepath.Join(l.Outside, "s65-dir")
			if err := os.Rename(d, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, d); err != nil {
				t.Fatal(err)
			}
		}})
	}
	return cases
}

// build builds the reader's tree and a layout beside its root: the
// sentinel tree is a sibling of the root on the same filesystem.
func build(t *testing.T, r Reader) (*Layout, Record) {
	t.Helper()
	if r.NeedsRoot && os.Geteuid() != 0 {
		t.Skip("reader requires root")
	}
	fx := r.Build(t)
	// The control read settles any record the reader itself publishes on
	// first access, so a later tree change is the hostile case's.
	if err, hung := call(fx.Read); hung || err != nil {
		t.Fatalf("control read = %v (blocked %v)", err, hung)
	}
	base := filepath.Dir(fx.Root)
	if fx.Base != "" {
		base = fx.Base
	}
	l := NewLayoutAt(t, base)
	for _, d := range []string{l.Root, l.Outside} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return l, fx
}

func RunRecords(t *testing.T, readers []Reader) {
	for _, r := range readers {
		t.Run(r.Name, func(t *testing.T) {
			l, fx := build(t, r)
			l.Close()
			for _, c := range recordCases(t, fx) {
				t.Run(c.name, func(t *testing.T) {
					if c.root && os.Geteuid() != 0 {
						t.Skip("needs root")
					}
					l, fx := build(t, r)
					defer l.Close()
					if c.race != nil {
						if bad := c.race(t, l, fx); bad != "" {
							t.Errorf("%s: %s", c.name, bad)
						}
						l.Check(t, c.name)
						return
					}
					c.plant(t, l, fx)
					l.Arm(t)
					err, hung := call(fx.Read, fx.Target)
					switch {
					case hung:
						t.Errorf("%s: reader blocked", c.name)
					case err == nil:
						t.Errorf("%s: reader accepted the hostile record", c.name)
					case !fx.Refused(err):
						t.Errorf("%s: untyped refusal %v", c.name, err)
					}
					l.Check(t, c.name)
				})
			}
		})
	}
}
