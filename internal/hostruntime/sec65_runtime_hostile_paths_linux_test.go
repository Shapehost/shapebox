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
	"context"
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

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// sec65Fixture is one reader over a valid state tree below root.
type sec65Fixture struct {
	// root is the reader's state root; its parent becomes the layout base.
	root string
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
	build func(t *testing.T) sec65Fixture
}

// sec65Root makes an empty private state root in a fresh private directory.
func sec65Root(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "state")
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

// sec65Recovery is the refusal of the helper's readers: ErrRecoveryRequired
// for a record that is not a private regular file, trusted's refusal of a
// planted link or foreign root, or the kernel's refusal returned unchanged:
// a symlink refused by O_NOFOLLOW or RESOLVE_NO_SYMLINKS (ELOOP), a component
// that is no longer a directory (ENOTDIR), a record missing after a moved
// directory (ENOENT), a socket opened by path (ENXIO), and a device the
// container's device cgroup refuses to open (EPERM, EACCES; on a host the
// open succeeds and the descriptor's type check refuses it).
func sec65Recovery(err error) bool {
	for _, want := range []error{ErrRecoveryRequired, errUntrustedNamespace, syscall.ELOOP, syscall.ENOTDIR, os.ErrNotExist, syscall.ENXIO, syscall.EPERM, syscall.EACCES} {
		if errors.Is(err, want) {
			return true
		}
	}
	return false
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

// sec65Socket binds a listening socket at target through the parent's
// descriptor (state paths can exceed sun_path).
func sec65Socket(t *testing.T, target string) error {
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

func sec65Cases(t *testing.T, fx sec65Fixture) []sec65Case {
	cases := []sec65Case{
		{name: "symlink-record", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			copy := sec65Attacker(t, l, fx)
			sec65Replace(t, fx.target, func(p string) error { return os.Symlink(copy, p) })
		}},
		{name: "foreign-root", plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			moved := filepath.Join(l.Outside, "s65-root")
			if err := os.Rename(fx.root, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, fx.root); err != nil {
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
	for i, a := range sec65Ancestors(fx.root, fx.target) {
		rel, _ := filepath.Rel(fx.root, a)
		cases = append(cases, sec65Case{name: fmt.Sprintf("symlink-ancestor-%d-%s", i, filepath.Base(a)), plant: func(t *testing.T, l *hostpathtest.Layout, fx sec65Fixture) {
			d := filepath.Join(fx.root, rel)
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

// sec65Build builds the reader's tree and a layout beside its root: the
// sentinel tree is a sibling of the root on the same filesystem.
func sec65Build(t *testing.T, r sec65Reader) (*hostpathtest.Layout, sec65Fixture) {
	t.Helper()
	if r.root && os.Geteuid() != 0 {
		t.Skip("reader requires root")
	}
	fx := r.build(t)
	// The control read settles any record the reader itself publishes on
	// first access, so a later tree change is the hostile case's.
	if err, hung := sec65Call(fx.read); hung || err != nil {
		t.Fatalf("control read = %v (blocked %v)", err, hung)
	}
	l := hostpathtest.NewLayoutAt(t, filepath.Dir(fx.root))
	for _, d := range []string{l.Root, l.Outside} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return l, fx
}

func sec65Run(t *testing.T, readers []sec65Reader) {
	for _, r := range readers {
		t.Run(r.name, func(t *testing.T) {
			l, fx := sec65Build(t, r)
			l.Close()
			for _, c := range sec65Cases(t, fx) {
				t.Run(c.name, func(t *testing.T) {
					if c.root && os.Geteuid() != 0 {
						t.Skip("needs root")
					}
					l, fx := sec65Build(t, r)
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
func sec65PoolReader(t *testing.T) sec65Fixture {
	root := sec65Root(t)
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
		root:   root,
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

// sec65GuestExecReader reads the guest exec journal the way Exec does
// (execDirectory, then execInventory) over one intent.
func sec65GuestExecReader(t *testing.T) sec65Fixture {
	root := sec65Root(t)
	id := hostpathtest.ValidID
	now := time.Now().UTC()
	in := guestExecIntent{Version: 1, ExecID: id, CommandSHA256: sec16Hash, StartOperationID: id[:31] + "1", StartedAt: now, RetainUntil: now.Add(time.Hour)}
	dir, err := execDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, id+".intent.json", in); err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{root: root, target: filepath.Join(dir, id+".intent.json"), nlink: true, refused: sec65Recovery, read: func() error {
		dir, err := execDirectory(root)
		if err != nil {
			return err
		}
		records, err := execInventory(dir, time.Now().UTC())
		if err == nil && (records[id].CommandSHA256 != in.CommandSHA256 || records[id].StartOperationID != in.StartOperationID) {
			return fmt.Errorf("exec journal read a different intent: %+v", records[id])
		}
		return err
	}}
}

// sec65GuestFileReader reads the guest file journal the way the file
// operations do (fileDirectory, then fileInventory) over one intent.
func sec65GuestFileReader(t *testing.T) sec65Fixture {
	root := sec65Root(t)
	id := hostpathtest.ValidID
	now := time.Now().UTC()
	in := guestFileIntent{Version: 1, FileID: id, CommandSHA256: sec16Hash, StartOperationID: id[:31] + "1", StartedAt: now, RetainUntil: now.Add(time.Hour)}
	dir, err := fileDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, id+".intent.json", in); err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{root: root, target: filepath.Join(dir, id+".intent.json"), nlink: true, refused: sec65Recovery, read: func() error {
		dir, err := fileDirectory(root)
		if err != nil {
			return err
		}
		records, err := fileInventory(context.Background(), dir, time.Now().UTC())
		if err == nil && (records[id].CommandSHA256 != in.CommandSHA256 || records[id].StartOperationID != in.StartOperationID) {
			return fmt.Errorf("file journal read a different intent: %+v", records[id])
		}
		return err
	}}
}

// sec65OrdinaryCleanupReader reads an ordinary resume cleanup journal record
// the way the cleanup lookups do: the workspace opened without following,
// then ordinaryCleanupRead below its family directory.
func sec65OrdinaryCleanupReader(t *testing.T) sec65Fixture {
	root := sec65Root(t)
	name := hostpathtest.ValidID + ".completed.json"
	record := map[string]any{"version": 1, "operation_id": hostpathtest.ValidID}
	open := func() (int, error) {
		return unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	fd, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = ordinaryCleanupWrite(fd, name, record); err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{root: root, target: filepath.Join(root, ordinaryCleanupJournalDirectory, name), nlink: true, refused: sec65Recovery, read: func() error {
		fd, err := open()
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var out map[string]any
		if err = ordinaryCleanupRead(fd, name, &out); err == nil && out["operation_id"] != hostpathtest.ValidID {
			return fmt.Errorf("cleanup journal read a different record: %v", out)
		}
		return err
	}}
}

// sec65Inventory is the reboot inventory's refusal: a typed
// RecoveryInventoryRefusal, or a kernel refusal returned unchanged.
func sec65Inventory(err error) bool {
	var refusal *RecoveryInventoryRefusal
	return errors.As(err, &refusal) || sec65Recovery(err)
}

// sec65RebootInventoryReader inspects a reboot inventory whose owner's
// runtime was retired by the real recovery writer and targets the recovery
// intent the inventory reads back.
func sec65RebootInventoryReader(t *testing.T) sec65Fixture {
	q, owner, _ := deadOwnerRecoveryFixture(t)
	root := q.FleetProfile.Workspace
	want, err := InspectRecoveryInventory(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{root: root, target: filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".intent.json"), nlink: true, refused: sec65Inventory, read: func() error {
		g, err := InspectRecoveryInventory(context.Background(), q)
		if err == nil && g.SHA256() != want.SHA256() {
			return fmt.Errorf("inventory read a different graph")
		}
		return err
	}}
}

// sec65RuntimeContextReader inspects an inventory with one qualified-lane
// runtime context (special files in the owner's jail) and targets the
// prepared ownership record the context's provenance is read from.
func sec65RuntimeContextReader(t *testing.T) sec65Fixture {
	q, _ := specialFixture(t)
	owner := q.Owners[0].OwnerOperationID
	root := q.FleetProfile.Workspace
	want, err := InspectRecoveryInventory(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.RuntimeContexts) != 1 {
		t.Fatalf("fixture has %d runtime contexts", len(want.RuntimeContexts))
	}
	return sec65Fixture{root: root, target: filepath.Join(root, "fleet", owner, "persistent-ownership", owner+".prepared.json"), nlink: true, refused: sec65Inventory, read: func() error {
		g, err := InspectRecoveryInventory(context.Background(), q)
		if err == nil && (g.SHA256() != want.SHA256() || len(g.RuntimeContexts) != 1) {
			return fmt.Errorf("inventory read a different graph")
		}
		return err
	}}
}

// sec65ResumeRetirementPlanReader reads a prior resume retirement plan
// (readResumeRetirementPlan, the replay step of PrepareCheckpointResume-
// Retirement) published by the plan writer, retirementWriteExact.
func sec65ResumeRetirementPlanReader(t *testing.T) sec65Fixture {
	root := sec65Root(t)
	id := hostpathtest.ValidID
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	dir, err := retirementEnsureDirectory(fd, "checkpoint-resume-retirements")
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(dir)
	plan := map[string]any{"version": 1, "operation_id": id}
	if err = retirementWriteExact(fd, "checkpoint-resume-retirements", id+".json", plan); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "checkpoint-resume-retirements", id+".json")
	want, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return sec65Fixture{root: root, target: target, refused: sec65Recovery, read: func() error {
		var stage string
		raw, err := readResumeRetirementPlan(root, id, &stage)
		if err == nil && !bytes.Equal(raw, want) {
			return fmt.Errorf("plan reader read different bytes")
		}
		return err
	}}
}

func sec65Readers() []sec65Reader {
	return []sec65Reader{
		{name: "network-pool-claims", build: sec65PoolReader},
		{name: "guest-exec-intents", root: true, build: sec65GuestExecReader},
		{name: "guest-file-intents", root: true, build: sec65GuestFileReader},
		{name: "ordinary-cleanup-journal", root: true, build: sec65OrdinaryCleanupReader},
		{name: "resume-retirement-plan", root: true, build: sec65ResumeRetirementPlanReader},
		{name: "reboot-inventory", root: true, build: sec65RebootInventoryReader},
		{name: "recovery-runtime-context", root: true, build: sec65RuntimeContextReader},
	}
}

func TestSEC65HostileRecordsRefusedByHelperReaders(t *testing.T) {
	sec65Run(t, sec65Readers())
}
