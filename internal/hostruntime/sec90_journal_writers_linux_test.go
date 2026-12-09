//go:build linux

package hostruntime

// SEC-90: the root helper's journal writers (the network pool claims, the
// fleet route records, and the guest exec and guest file intents, results
// and terminals) create, read, remove and fsync their records below the
// journal descriptor, opened beneath the pinned workspace as the SEC-86
// readers open it. Each writer runs the SEC-82 ancestor and root races in
// writer mode (hostpathtest.Record.Writes): the journal directory and the
// workspace are exchanged with a symlink to a faithful copy in the sentinel
// tree while the writer runs, and no record may be created in the copy.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// sec90ID is the n-th operation id of a writer fixture.
func sec90ID(n int) string { return fmt.Sprintf("%032x", n+1) }

// sec90Collect removes the records a writer published below the genuine
// journal directory, opened by the fixture before any race, so a race of
// thousands of calls keeps the journal at its fixture's size. A record the
// writer did not publish (it refused) is not there.
func sec90Collect(journal *os.File, names ...string) {
	for _, n := range names {
		_ = unix.Unlinkat(int(journal.Fd()), n, 0)
	}
}

// sec90Genuine opens the journal directory by path for sec90Collect.
func sec90Genuine(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// sec90PoolWriter publishes a new claim (and replays it) on every call.
func sec90PoolWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	owner, err := poolOwner()
	if err != nil {
		t.Fatal(err)
	}
	claim := func(n int) poolClaim {
		id := sec90ID(n)
		return poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}
	}
	if err = writePool(root, ".intent.json", claim(0)); err != nil {
		t.Fatal(err)
	}
	genuine := sec90Genuine(t, filepath.Join(root, "persistent-network"))
	n := 0
	return hostpathtest.Record{Root: root, Target: filepath.Join(root, "persistent-network", sec90ID(0)+".intent.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
		n++
		c := claim(n)
		defer sec90Collect(genuine, c.ID+".intent.json")
		if err := writePool(root, ".intent.json", c); err != nil {
			return err
		}
		return writePool(root, ".intent.json", c)
	}}
}

// sec90FleetRouteWriter publishes a new route record on every call, the way
// StartProfile, RestartProfile and the checkpoint alias do (writeRoute).
func sec90FleetRouteWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	fleetDir := filepath.Join(root, "fleet")
	if err := os.Mkdir(fleetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("b", 64)
	base := Profile{Workspace: root, Kernel: Artifact{SHA256: hash}, RootFS: Artifact{SHA256: hash}, DataDisk: Artifact{SHA256: hash}, Firecracker: Artifact{SHA256: hash}, Jailer: Artifact{SHA256: hash}}
	shape := retainedSourceShape()
	limits := FleetLimits{UIDBase: 100000, GIDBase: 100000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 1 << 20}
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: fleetDir, limits: limits, managers: map[string]*PersistentManager{}}
	entry := func(id string) fleetEntry {
		return fleetEntry{Version: 1, OperationID: id, Owner: sec90ID(0), CommandSHA256: hash, ProfileSHA256: profileHash(base), RuntimeProfile: cloneRuntimeProfile(&shape), RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, NetworkMode: "isolated_no_nic"}
	}
	if err := f.writeRoute(sec90ID(0), entry(sec90ID(0))); err != nil {
		t.Fatal(err)
	}
	genuine := sec90Genuine(t, fleetDir)
	n := 0
	return hostpathtest.Record{Root: root, Target: filepath.Join(fleetDir, sec90ID(0)+".json"), Refused: sec65Recovery, Writes: true, Read: func() error {
		n++
		id := sec90ID(n)
		defer sec90Collect(genuine, id+".json")
		return f.writeRoute(id, entry(id))
	}}
}

// sec90ExecManager is execFixture with its workspace at root and a request
// window, so a completed result also publishes its retirement terminal.
func sec90ExecManager(t *testing.T, root string) (*PersistentManager, *execBackendFake, guestexec.Command, func(guestexec.Command) (guestexec.Result, error)) {
	m, b, c, s := execFixture(t)
	m.p.Workspace = root
	lock, err := persistentLock(root)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	c.RequestWindowUnix = c.IssuedAt.Unix()
	return m, b, c, func(c guestexec.Command) (guestexec.Result, error) {
		return m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
	}
}

// sec90GuestExecWriter runs a new guest exec on every call: its intent,
// result and terminal are published below the journal descriptor.
func sec90GuestExecWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	_, _, c, exec := sec90ExecManager(t, root)
	if r, err := exec(c); err != nil || r.Status != "completed" {
		t.Fatalf("control exec: %+v %v", r, err)
	}
	dir := filepath.Join(root, "guest-exec")
	if _, err := os.Lstat(filepath.Join(dir, c.ExecID+".terminal.json")); err != nil {
		t.Fatalf("control exec published no terminal: %v", err)
	}
	genuine := sec90Genuine(t, dir)
	n := 0
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, c.ExecID+".intent.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
		n++
		next := c
		next.ExecID = sec90ID(1000000 + n)
		defer sec90Collect(genuine, next.ExecID+".intent.json", next.ExecID+".result.json", next.ExecID+".terminal.json")
		r, err := exec(next)
		if err == nil && r.Status != "completed" {
			return fmt.Errorf("exec %s", r.Status)
		}
		return err
	}}
}

// sec90GuestFileWriter runs a new guest file put on every call.
func sec90GuestFileWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	m, _, c, s := fileFixture(t)
	m.p.Workspace = root
	lock, err := persistentLock(root)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	if r, err := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey()); err != nil || r.Status != "completed" {
		t.Fatalf("control file: %+v %v", r, err)
	}
	dir := filepath.Join(root, "guest-files")
	genuine := sec90Genuine(t, dir)
	n := 0
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, c.FileID+".intent.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
		n++
		next := c
		next.FileID = sec90ID(1000000 + n)
		defer sec90Collect(genuine, next.FileID+".intent.json", next.FileID+".result.json")
		r, err := m.File(context.Background(), next, fileGrant(t, next, s), s.PublicKey())
		if err == nil && r.Status != "completed" {
			return fmt.Errorf("file %s", r.Status)
		}
		return err
	}}
}

func sec90HelperWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "pool-claims", Build: sec90PoolWriter},
		{Name: "fleet-routes", Build: sec90FleetRouteWriter},
		{Name: "guest-exec", NeedsRoot: true, Build: sec90GuestExecWriter},
		{Name: "guest-file", NeedsRoot: true, Build: sec90GuestFileWriter},
	}
}

// No helper journal writer is a known loser: SEC-90 creates and opens each
// journal by descriptor beneath the pinned workspace and publishes its
// records relative to it.
func TestSEC90AncestorAndRootRacesAgainstHelperWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90HelperWriters(), nil)
}

// SEC-90: the pool directory is created and opened with
// RESOLVE_NO_SYMLINKS, not only RESOLVE_BENEATH. It is exchanged, while
// claims are written, with a relative symlink to a directory beneath the
// workspace (RESOLVE_BENEATH alone would follow it); no claim may be
// published there.
func TestSEC90PoolWriterRefusesSymlinkBeneathWorkspace(t *testing.T) {
	fx := sec90PoolWriter(t)
	root := fx.Root
	dir := filepath.Join(root, "persistent-network")
	other := filepath.Join(root, "persistent-network-other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(root), "alt")
	if err := os.Symlink("persistent-network-other", alt); err != nil {
		t.Fatal(err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if err := fx.Read(); err != nil && !fx.Refused(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published a claim through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-90: Exec and File keep the journal descriptor they opened until the
// result is published. The journal is moved away while the guest runs and
// a fresh directory takes its path; the result (and the exec's retirement
// terminal) must be published in the opened journal, next to its intent,
// and the directory now at the path must stay empty.
func TestSEC90ResultsPublishedBelowOpenedJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	swap := func(t *testing.T, dir string) func() {
		return func() {
			if err := os.Rename(dir, dir+"-opened"); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Error(err)
			}
		}
	}
	check := func(t *testing.T, dir string, want []string) {
		t.Helper()
		if got := sec90Names(t, dir+"-opened"); !slices.Equal(got, want) {
			t.Errorf("opened journal holds %v, want %v", got, want)
		}
		if got := sec90Names(t, dir); len(got) != 0 {
			t.Errorf("the directory at the journal's path holds %v", got)
		}
	}
	t.Run("guest-exec", func(t *testing.T) {
		root := hostpathtest.NewRoot(t)
		_, b, c, exec := sec90ExecManager(t, root)
		dir := filepath.Join(root, "guest-exec")
		moved := swap(t, dir)
		b.run = func(context.Context) (guestprotocol.Response, error) {
			moved()
			return guestprotocol.Response{Version: 1, ID: c.ExecID, Exec: &guestprotocol.ExecResult{ExitCode: 0, Stdout: []byte("once")}}, nil
		}
		if r, err := exec(c); err != nil || r.Status != "completed" {
			t.Fatalf("exec: %+v %v", r, err)
		}
		check(t, dir, []string{c.ExecID + ".intent.json", c.ExecID + ".result.json", c.ExecID + ".terminal.json"})
	})
	t.Run("guest-file", func(t *testing.T) {
		root := hostpathtest.NewRoot(t)
		m, b, c, s := fileFixture(t)
		m.p.Workspace = root
		lock, err := persistentLock(root)
		if err != nil {
			t.Fatal(err)
		}
		m.lock = lock
		defer lock.Close()
		dir := filepath.Join(root, "guest-files")
		m.session = &sec90HookedFile{fileBackendFake: b, hook: swap(t, dir)}
		if r, err := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey()); err != nil || r.Status != "completed" {
			t.Fatalf("file: %+v %v", r, err)
		}
		check(t, dir, []string{c.FileID + ".intent.json", c.FileID + ".result.json"})
	})
}

// sec90HookedFile runs hook when the guest file operation is sent.
type sec90HookedFile struct {
	*fileBackendFake
	hook func()
}

func (h *sec90HookedFile) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	if r.Op == "file" {
		h.hook()
	}
	return h.fileBackendFake.Exec(ctx, r)
}

func sec90Names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// SEC-90: each writer makes its directory checks on the descriptors and
// publishes nothing when they fail: the pool directory and the fleet
// directory not private (group-writable or mode 0750; the fleet directory
// may be 0750, so only group-writable), and the guest exec and guest file
// journals not mode 0700 or group-writable. The restored tree is written
// again.
func TestSEC90HelperWritersCheckOnDescriptor(t *testing.T) {
	for _, r := range sec90HelperWriters() {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot && os.Geteuid() != 0 {
				t.Skip("writer requires root")
			}
			fx := r.Build(t)
			journal := filepath.Dir(fx.Target)
			modes := []os.FileMode{0o720, 0o750}
			want := []error{ErrRecoveryRequired, ErrRecoveryRequired}
			switch r.Name {
			case "fleet-routes":
				modes, want = []os.FileMode{0o720, 0o702}, []error{ErrRecoveryRequired, ErrRecoveryRequired}
			case "guest-exec", "guest-file":
				want = []error{errUntrustedNamespace, ErrRecoveryRequired}
			}
			for i, mode := range modes {
				if err := os.Chmod(journal, mode); err != nil {
					t.Fatal(err)
				}
				before := sec90Names(t, journal)
				err := fx.Read()
				after := sec90Names(t, journal)
				if e := os.Chmod(journal, 0o700); e != nil {
					t.Fatal(e)
				}
				if !errors.Is(err, want[i]) {
					t.Errorf("mode %o: %v, want %v", mode, err, want[i])
				}
				if !slices.Equal(before, after) {
					t.Errorf("mode %o: the refused writer changed the journal: %v, then %v", mode, before, after)
				}
				if err := fx.Read(); err != nil {
					t.Errorf("mode %o restored: %v", mode, err)
				}
			}
		})
	}
}

// SEC-90: every helper writer closes the workspace and journal descriptors
// it opens, on success and on refusal (the journal directory
// group-writable). The garbage collector is off while descriptors are
// counted, so an *os.File left to its finalizer counts as a leak.
func TestSEC90HelperWritersCloseDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range sec90HelperWriters() {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot && os.Geteuid() != 0 {
				t.Skip("writer requires root")
			}
			// Each phase writes its own fixture, in a fixed order.
			for _, phase := range []string{"write", "refused"} {
				fx := r.Build(t)
				write := fx.Read
				if phase == "refused" {
					journal := filepath.Dir(fx.Target)
					write = func() error {
						if err := os.Chmod(journal, 0o720); err != nil {
							t.Fatal(err)
						}
						err := fx.Read()
						if e := os.Chmod(journal, 0o700); e != nil {
							t.Fatal(e)
						}
						if err == nil {
							t.Fatal("wrote below a group-writable journal")
						}
						return nil
					}
				}
				if err := write(); err != nil {
					t.Fatalf("%s control: %v", phase, err)
				}
				gc := debug.SetGCPercent(-1)
				before := open()
				for range 20 {
					if err := write(); err != nil {
						t.Fatalf("%s: %v", phase, err)
					}
				}
				after := open()
				debug.SetGCPercent(gc)
				if after > before {
					t.Errorf("%s: %d descriptors open before 20 writes, %d after", phase, before, after)
				}
			}
		})
	}
}

// sec90ReplayWriter is a guest exec or guest file whose intent is durable
// and whose result is missing: every call takes the replay branch, which
// publishes the "intent_without_result" result below the journal
// descriptor. The fixture removes that result (through the genuine
// directory) before and after each call, so every call publishes it again.
func sec90ReplayWriter(t *testing.T, root, journal, intent, result string, control func() error, replay func() (string, string, error)) hostpathtest.Record {
	t.Helper()
	if err := control(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, journal)
	genuine := sec90Genuine(t, dir)
	sec90Collect(genuine, result, strings.TrimSuffix(result, ".result.json")+".terminal.json")
	if _, err := os.Lstat(filepath.Join(dir, intent)); err != nil {
		t.Fatalf("control intent: %v", err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, intent), Refused: sec65Recovery, Writes: true, Read: func() error {
		sec90Collect(genuine, result)
		defer sec90Collect(genuine, result)
		status, code, err := replay()
		if err == nil && (status != "unknown" || code != "intent_without_result") {
			return fmt.Errorf("replay %s %s", status, code)
		}
		return err
	}}
}

func sec90GuestExecReplayWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	_, _, c, exec := sec90ExecManager(t, root)
	return sec90ReplayWriter(t, root, "guest-exec", c.ExecID+".intent.json", c.ExecID+".result.json", func() error {
		r, err := exec(c)
		if err == nil && r.Status != "completed" {
			err = fmt.Errorf("control exec %s", r.Status)
		}
		return err
	}, func() (string, string, error) {
		r, err := exec(c)
		return r.Status, r.ErrorCode, err
	})
}

func sec90GuestFileReplayWriter(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	m, _, c, s := fileFixture(t)
	m.p.Workspace = root
	lock, err := persistentLock(root)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	file := func() (string, string, error) {
		r, err := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey())
		return r.Status, r.ErrorCode, err
	}
	return sec90ReplayWriter(t, root, "guest-files", c.FileID+".intent.json", c.FileID+".result.json", func() error {
		status, _, err := file()
		if err == nil && status != "completed" {
			err = fmt.Errorf("control file %s", status)
		}
		return err
	}, file)
}

// SEC-90 review (rv979): the replay branch of Exec and File publishes its
// "intent_without_result" result below the journal descriptor too; a
// result written there by path lands in the copy when the workspace or the
// journal is exchanged.
func TestSEC90AncestorAndRootRacesAgainstHelperReplayWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, []hostpathtest.Reader{
		{Name: "guest-exec-replay", NeedsRoot: true, Build: sec90GuestExecReplayWriter},
		{Name: "guest-file-replay", NeedsRoot: true, Build: sec90GuestFileReplayWriter},
	}, nil)
}

// SEC-90 review (rv979): writeExclusiveAt, the create of every helper
// record below a journal descriptor, never replaces a record or follows a
// symlink planted at the record's name: it refuses with EEXIST and the
// existing record keeps its bytes.
func TestSEC90WriteExclusiveAtNeverReplaces(t *testing.T) {
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = writeExclusiveAt(dir, "r.json", 1); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("r.json", filepath.Join(path, "s.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"r.json", "s.json"} {
		if err = writeExclusiveAt(dir, name, 2); !errors.Is(err, unix.EEXIST) {
			t.Errorf("%s: %v, want EEXIST", name, err)
		}
		if raw, err := os.ReadFile(filepath.Join(path, "r.json")); err != nil || string(raw) != "1" {
			t.Errorf("%s: the record became %q (%v)", name, raw, err)
		}
	}
}
