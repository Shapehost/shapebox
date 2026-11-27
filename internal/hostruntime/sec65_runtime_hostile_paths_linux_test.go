//go:build linux

package hostruntime

// SEC-65 runtime hostile cases for the helper's own disk-record readers (the
// remainder of SEC-16). Each reader gets a full, valid state tree built by
// the product writers below a hostpathtest layout root; the control read must
// succeed. Every case then rebuilds that tree, replaces the record the reader
// opens (or one of its ancestor directories, or the root itself) with a
// hostile object and calls the reader the way the product does:
//
//   - a symlink to a byte-identical record beside the root, at the record
//     and at every ancestor directory below the root (the copy is moved
//     beside the root, so following the link opens the watched sentinel
//     tree);
//   - the root itself replaced by a symlink to a copy (a foreign root);
//   - a hard link to a file beside the root, FIFO, character device, socket
//     or directory in place of the record;
//   - an oversized record (the valid JSON padded with whitespace, which the
//     decoder would accept), a wrong mode and a wrong owner;
//   - a race that atomically exchanges the record with a symlink to the copy,
//     or with a FIFO, while the reader is called repeatedly (a check by path
//     followed by an open by path loses this race).
//
// Every case requires the reader's typed refusal (no hostile static case is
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
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// sec65Fixture is one reader over a valid state tree below root.
type sec65Fixture struct {
	// target is the record file the reader opens.
	target string
	// read calls the reader the way the product does.
	read func() error
	// refused reports whether err is the reader's typed refusal.
	refused func(error) bool
	// nlink is set when the reader refuses a record with a second link;
	// readers without it are given a hard link to a non-record file only.
	nlink bool
}

type sec65Reader struct {
	name string
	// root is set when the reader requires root-owned ancestors.
	root  bool
	build func(t *testing.T, root string) sec65Fixture
}

// sec65Recovery is the refusal of readers that answer ErrRecoveryRequired for
// a record that is not a private regular file. A symlink refused by
// O_NOFOLLOW (ELOOP), a directory component that is not one (ENOTDIR) or a
// missing record after a moved directory (ENOENT) is also typed: the reader
// returns the kernel's refusal unchanged.
func sec65Recovery(err error) bool {
	return errors.Is(err, ErrRecoveryRequired) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, os.ErrNotExist)
}

type sec65Case struct {
	name string
	// root marks a case that needs root (mknod, chown).
	root  bool
	plant func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture)
	// race replaces the single call by a repeated call under an exchange.
	race func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) string
}

const sec65CallTimeout = 10 * time.Second

// sec65Call runs read with a deadline. A call that blocks is reported, and
// any FIFO at paths is opened for writing so the blocked reader returns.
func sec65Call(read func() error, fifos ...string) (error, bool) {
	done := make(chan error, 1)
	go func() { done <- read() }()
	select {
	case err := <-done:
		return err, false
	case <-time.After(sec65CallTimeout):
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

// sec65Attacker copies the record beside the root (byte-identical, so a
// reader that follows a link to it would accept it).
func sec65Attacker(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) string {
	t.Helper()
	b, err := os.ReadFile(fx.target)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(l.Outside, "s65-"+filepath.Base(fx.target))
	if err = os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sec65Replace(t *testing.T, target string, make func(string) error) {
	t.Helper()
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := make(target); err != nil {
		t.Fatal(err)
	}
}

// sec65Ancestors lists the directories strictly below root that contain
// target, outermost first.
func sec65Ancestors(root, target string) []string {
	var out []string
	for d := filepath.Dir(target); d != root && strings.HasPrefix(d, root+string(filepath.Separator)); d = filepath.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

func sec65Socket(t *testing.T, target string) error {
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	p := filepath.Join(dir, "s")
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: p}); err != nil {
		return err
	}
	if err = unix.Listen(fd, 1); err != nil {
		return err
	}
	if err = os.Chmod(p, 0o600); err != nil {
		return err
	}
	return os.Rename(p, target)
}

// sec65Exchange atomically swaps target with alt while read is called
// repeatedly, and restores the tree. It returns a failure description.
func sec65Exchange(t *testing.T, fx sec65Fixture, alt string, fifos ...string) string {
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
			if err := unix.Renameat2(unix.AT_FDCWD, fx.target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
				swapErr = err
				return
			}
			swaps++
		}
	}()
	var calls, accepted, refused int
	var bad []string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && len(bad) == 0; {
		err, hung := sec65Call(fx.read, append([]string{fx.target, alt}, fifos...)...)
		calls++
		switch {
		case hung:
			bad = append(bad, "call blocked")
		case err == nil:
			accepted++
		case fx.refused(err):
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
		if err := unix.Renameat2(unix.AT_FDCWD, fx.target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("race: %d calls (%d accepted, %d refused) over %d exchanges", calls, accepted, refused, swaps)
	if swaps < calls {
		t.Logf("race: fewer exchanges than calls; the window was exercised weakly")
	}
	return strings.Join(bad, "; ")
}

func sec65Cases(t *testing.T, fx sec65Fixture, root string) []sec65Case {
	cases := []sec65Case{
		{name: "symlink-record", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			copy := sec65Attacker(t, l, fx)
			sec65Replace(t, fx.target, func(p string) error { return os.Symlink(copy, p) })
		}},
		{name: "foreign-root", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			moved := filepath.Join(l.Outside, "s65-root")
			if err := os.Rename(l.Root, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, l.Root); err != nil {
				t.Fatal(err)
			}
		}},
		// A hard link to a byte-identical copy owned by another user: the
		// only hard link an attacker could leave (protected_hardlinks and
		// the private directory keep the helper's own inodes out of reach).
		{name: "hardlink-foreign-owner", root: true, plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			copy := sec65Attacker(t, l, fx)
			if err := os.Lchown(copy, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			sec65Replace(t, fx.target, func(p string) error { return os.Link(copy, p) })
		}},
		{name: "fifo", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			sec65Replace(t, fx.target, func(p string) error { return unix.Mkfifo(p, 0o600) })
		}},
		{name: "device", root: true, plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			sec65Replace(t, fx.target, func(p string) error { return unix.Mknod(p, unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3))) })
		}},
		{name: "socket", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			sec65Replace(t, fx.target, func(p string) error { return sec65Socket(t, p) })
		}},
		{name: "directory", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			sec65Replace(t, fx.target, func(p string) error { return os.Mkdir(p, 0o700) })
		}},
		{name: "oversized", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			b, err := os.ReadFile(fx.target)
			if err != nil {
				t.Fatal(err)
			}
			b = append(b, bytes.Repeat([]byte(" "), 1<<20)...)
			if err = os.WriteFile(fx.target, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "mode-0640", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			if err := os.Chmod(fx.target, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "foreign-owner", root: true, plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			if err := os.Lchown(fx.target, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "race-symlink", race: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) string {
			copy := sec65Attacker(t, l, fx)
			swap := filepath.Join(l.Base, "swap")
			if err := os.Mkdir(swap, 0o700); err != nil {
				t.Fatal(err)
			}
			alt := filepath.Join(swap, "alt")
			if err := os.Symlink(copy, alt); err != nil {
				t.Fatal(err)
			}
			l.Arm(t)
			return sec65Exchange(t, fx, alt)
		}},
		{name: "race-fifo", race: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) string {
			swap := filepath.Join(l.Base, "swap")
			if err := os.Mkdir(swap, 0o700); err != nil {
				t.Fatal(err)
			}
			alt := filepath.Join(swap, "alt")
			if err := unix.Mkfifo(alt, 0o600); err != nil {
				t.Fatal(err)
			}
			l.Arm(t)
			return sec65Exchange(t, fx, alt)
		}},
	}
	if fx.nlink {
		cases = append(cases, sec65Case{name: "hardlink-own-copy", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			copy := sec65Attacker(t, l, fx)
			sec65Replace(t, fx.target, func(p string) error { return os.Link(copy, p) })
		}})
	}
	for i, a := range sec65Ancestors(root, fx.target) {
		rel, _ := filepath.Rel(root, a)
		cases = append(cases, sec65Case{name: fmt.Sprintf("symlink-ancestor-%d-%s", i, filepath.Base(a)), plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			d := filepath.Join(l.Root, rel)
			moved := filepath.Join(l.Outside, fmt.Sprintf("s65-dir-%d", i))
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

// sec65Layout makes a layout whose base is a root-owned, protected
// directory when the reader needs it (TMPDIR must then be a protected
// namespace, as in the lab runs).
func sec65Layout(t *testing.T, r sec65Reader) *hostpathtest.Layout {
	t.Helper()
	if r.root && os.Geteuid() != 0 {
		t.Skip("reader requires root-owned ancestors")
	}
	l := hostpathtest.NewLayout(t)
	for _, d := range []string{l.Base, l.Root, l.Outside} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func sec65Run(t *testing.T, readers []sec65Reader) {
	for _, r := range readers {
		t.Run(r.name, func(t *testing.T) {
			l := sec65Layout(t, r)
			fx := r.build(t, l.Root)
			if err, hung := sec65Call(fx.read); hung || err != nil {
				t.Fatalf("control read = %v (blocked %v)", err, hung)
			}
			l.Close()
			for _, c := range sec65Cases(t, fx, l.Root) {
				t.Run(c.name, func(t *testing.T) {
					if c.root && os.Geteuid() != 0 {
						t.Skip("needs root")
					}
					l := sec65Layout(t, r)
					defer l.Close()
					fx := r.build(t, l.Root)
					if c.race != nil {
						if bad := c.race(t, l, fx); bad != "" {
							t.Errorf("%s: %s", c.name, bad)
						}
						l.Check(t, c.name)
						return
					}
					c.plant(t, l, fx)
					l.Arm(t)
					err, hung := sec65Call(fx.read, fx.target)
					switch {
					case hung:
						t.Errorf("%s: reader blocked", c.name)
					case err == nil:
						t.Errorf("%s: reader accepted the hostile record", c.name)
					case !fx.refused(err):
						t.Errorf("%s: untyped refusal %v", c.name, err)
					}
					l.Check(t, c.name)
				})
			}
		})
	}
}

// sec65PoolReader reads the network pool claims (readPool, the reader every
// pool transaction and the tenant prune start from) over one intent record.
func sec65PoolReader(t *testing.T, root string) sec65Fixture {
	owner, err := poolOwner()
	if err != nil {
		t.Fatal(err)
	}
	id := hostpathtest.ValidID
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}
	if err = writePool(root, ".intent.json", claim); err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{
		target: filepath.Join(root, "persistent-network", id+".intent.json"),
		read: func() error {
			records, err := readPool(root)
			if err == nil && records[id].Claim != claim {
				return fmt.Errorf("pool read a different claim: %+v", records[id])
			}
			return err
		},
		refused: sec65Recovery,
	}
}

func sec65Readers() []sec65Reader {
	return []sec65Reader{
		{name: "network-pool-claims", build: sec65PoolReader},
	}
}

func TestSEC65HostileRecordsRefusedByHelperReaders(t *testing.T) {
	sec65Run(t, sec65Readers())
}
