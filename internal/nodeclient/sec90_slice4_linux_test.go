//go:build linux

package nodeclient

// SEC-90 slice 4. The node agent reads its host-stack baseline below the
// state directory it pinned (readHostStackBaseline), and the root shapebox
// node trust-stage tool pins the agent's state directory and the directory
// of node-ca.pem once per run and reads identity.json, the rebind record
// and node-ca.pem, and writes the rebind record and node-ca.pem
// (temporary file, fsync, rename, directory fsync), below those
// descriptors. The writers race in writer mode and the readers in reader
// mode; each operation is checked with the pinned directory moved away
// inside the call (stateRootOpenedHook), with a descriptor count with the
// garbage collector off, and the tool's barriers are traced through
// journalSyncHook.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"github.com/shapehost/shapebox/internal/hoststack"
)

// sec90Baseline is a client whose state directory holds a sanctioned
// host-stack baseline.
func sec90Baseline(t *testing.T) (*Client, *hoststack.Baseline) {
	t.Helper()
	c := sec65Client(t)
	s := hoststack.Stack{Version: 1, Architecture: "amd64", HostIDSHA256: strings.Repeat("a", 64), Kernel: "6.8.0-1 #1 SMP", CPUFingerprintSHA256: strings.Repeat("b", 64), FirecrackerSHA256: strings.Repeat("c", 64), JailerSHA256: strings.Repeat("d", 64)}
	b, err := hoststack.NewBaseline(s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = hoststack.WriteBaseline(c.hostStackBaselinePath(), b, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	return c, &b
}

func sec90ReadBaseline(c *Client, want *hoststack.Baseline) error {
	b, err := readHostStackBaseline(c.cfg.StateDirectory, os.Getuid())
	if err == nil && (b == nil || b.StackSHA256 != want.StackSHA256) {
		return fmt.Errorf("baseline %+v", b)
	}
	return err
}

// sec90Trust is an enrolled node whose node-ca.pem lives in its own
// directory (as an installed node's /etc/shapebox-services is apart
// from its state directory), with genuine descriptors of both directories
// to reset the tool's writes between calls.
type sec90Trust struct {
	n             trustNode
	ca            string
	req           TrustStageRequest
	to            string
	original      []byte
	stateFD, caFD *os.File
}

func newSEC90Trust(t *testing.T) *sec90Trust {
	t.Helper()
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	ca := filepath.Join(n.dir, "ca")
	if err := os.Mkdir(ca, 0o700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(ca, "node-ca.pem")
	if err := os.Rename(n.cfg.NodeCAFile, moved); err != nil {
		t.Fatal(err)
	}
	n.cfg.NodeCAFile = moved
	x := &sec90Trust{n: n, ca: ca, req: stageRequest(n, c2), original: readFile(t, moved)}
	p, err := TrustStagePlanFor(x.req)
	if err != nil {
		t.Fatal(err)
	}
	x.to = p.ToSHA256
	for _, f := range []struct {
		dir string
		fd  **os.File
	}{{n.cfg.StateDirectory, &x.stateFD}, {ca, &x.caFD}} {
		d, err := os.Open(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		*f.fd = d
	}
	return x
}

// apply stages the second CA, then resets both files through the genuine
// directories, so every call writes again.
func (x *sec90Trust) apply() error {
	defer x.reset()
	p, err := TrustStageApply(x.req, x.to)
	if err == nil && p.AlreadyApplied {
		return errors.New("apply found the plan applied")
	}
	return err
}

func (x *sec90Trust) reset() {
	_ = unix.Unlinkat(int(x.stateFD.Fd()), NodeCARebindFile, 0)
	fd, err := unix.Openat(int(x.caFD.Fd()), "node-ca.pem", unix.O_WRONLY|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		_, _ = unix.Write(fd, x.original)
		unix.Close(fd)
	}
}

func (x *sec90Trust) plan() error {
	p, err := TrustStagePlanFor(x.req)
	if err == nil && (p.ToSHA256 != x.to || p.AlreadyApplied) {
		return fmt.Errorf("plan %+v", p)
	}
	return err
}

func sec90TrustRefused(err error) bool {
	return errors.Is(err, errTrustStageStateDirectory) || sec65Refused(err)
}

// sec90Slice4Ops are the slice's node-side writers (writes) and readers.
func sec90Slice4Ops(writes bool) []hostpathtest.Reader {
	trust := func(state bool, run func(x *sec90Trust) error) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			x := newSEC90Trust(t)
			fx := hostpathtest.Record{Root: x.ca, Target: filepath.Join(x.ca, "node-ca.pem"), Refused: sec90TrustRefused, Writes: writes, Read: func() error { return run(x) }}
			if state {
				fx.Root, fx.Target = x.n.cfg.StateDirectory, filepath.Join(x.n.cfg.StateDirectory, "identity.json")
				if writes {
					fx.Target = filepath.Join(x.n.cfg.StateDirectory, NodeCARebindFile)
				}
			}
			return fx
		}
	}
	if writes {
		return []hostpathtest.Reader{
			{Name: "trust-stage-apply-state", Build: trust(true, (*sec90Trust).apply)},
			{Name: "trust-stage-apply-ca", Build: trust(false, (*sec90Trust).apply)},
		}
	}
	return []hostpathtest.Reader{
		{Name: "host-stack-baseline", Build: func(t *testing.T) hostpathtest.Record {
			c, b := sec90Baseline(t)
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: c.hostStackBaselinePath(), Refused: sec65Refused, Read: func() error { return sec90ReadBaseline(c, b) }}
		}},
		{Name: "trust-stage-plan-state", Build: trust(true, (*sec90Trust).plan)},
		{Name: "trust-stage-plan-ca", Build: trust(false, (*sec90Trust).plan)},
	}
}

// No slice 4 operation is a known loser: each pins its directories once
// and acts below them.
func TestSEC90AncestorAndRootRacesAgainstSlice4NodeWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice4Ops(true), nil)
}

func TestSEC90AncestorAndRootRacesAgainstSlice4NodeReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice4Ops(false), nil)
}

// SEC-90 slice 4: each operation acts below the directory it pinned. The
// pinned directory is moved away right after the pin; a copy of its files
// takes its path, with the records the operation reads replaced by bytes
// that are not records ("replaced"), or nothing does ("missing"). The
// operation must succeed, write only in the pinned directory, and leave the
// path as it was.
func TestSEC90Slice4ActsBelowPinnedDirectory(t *testing.T) {
	type moveCase struct {
		name string
		// setup returns the operation, the directory pinned and moved, the
		// files a replacement copy garbles, and a check of the moved
		// directory.
		setup func(t *testing.T) (run func() error, dir string, garbage []string, check func(t *testing.T, moved string))
	}
	applied := func(x *sec90Trust, name string) func(t *testing.T, moved string) {
		return func(t *testing.T, moved string) {
			raw, err := os.ReadFile(filepath.Join(moved, name))
			if err != nil {
				t.Fatal(err)
			}
			if name == "node-ca.pem" && sha256Hex(raw) != x.to {
				t.Error("the pinned directory's node-ca.pem is not the plan's set")
			}
		}
	}
	cases := []moveCase{
		{"baseline", func(t *testing.T) (func() error, string, []string, func(*testing.T, string)) {
			c, b := sec90Baseline(t)
			return func() error { return sec90ReadBaseline(c, b) }, c.cfg.StateDirectory, []string{hoststack.BaselineFileName}, nil
		}},
		{"plan-state", func(t *testing.T) (func() error, string, []string, func(*testing.T, string)) {
			x := newSEC90Trust(t)
			return x.plan, x.n.cfg.StateDirectory, []string{"identity.json", NodeCARebindFile}, nil
		}},
		{"plan-ca", func(t *testing.T) (func() error, string, []string, func(*testing.T, string)) {
			x := newSEC90Trust(t)
			return x.plan, x.ca, []string{"node-ca.pem"}, nil
		}},
		{"apply-state", func(t *testing.T) (func() error, string, []string, func(*testing.T, string)) {
			x := newSEC90Trust(t)
			return func() error { _, err := TrustStageApply(x.req, x.to); return err }, x.n.cfg.StateDirectory, []string{"identity.json"}, applied(x, NodeCARebindFile)
		}},
		{"apply-ca", func(t *testing.T) (func() error, string, []string, func(*testing.T, string)) {
			x := newSEC90Trust(t)
			return func() error { _, err := TrustStageApply(x.req, x.to); return err }, x.ca, []string{"node-ca.pem"}, applied(x, "node-ca.pem")
		}},
	}
	for _, c := range cases {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				run, dir, garbage, check := c.setup(t)
				moved := sec90OnStatePin(t, dir, phase == "replaced")
				var copied map[string]string
				if phase == "replaced" {
					// After the move of dir (the tool pins two directories).
					moveAway := stateRootOpenedHook
					var once sync.Once
					stateRootOpenedHook = func(root *os.File) {
						moveAway(root)
						if root.Name() != dir {
							return
						}
						once.Do(func() {
							for _, name := range garbage {
								if err := os.WriteFile(filepath.Join(dir, name), []byte("not a record"), 0o600); err != nil {
									t.Error(err)
								}
							}
							copied = sec90Files(t, dir)
						})
					}
				}
				err := run()
				stateRootOpenedHook = nil
				if err != nil {
					t.Fatalf("operation: %v", err)
				}
				if _, err := os.Lstat(moved); err != nil {
					t.Fatalf("the pinned directory was not moved: %v", err)
				}
				if got := sec90Files(t, dir); !sec90SameFiles(got, copied) {
					t.Errorf("the directory at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if check != nil {
					check(t, moved)
				}
				for _, d := range []string{moved, dir} {
					for name := range sec90Files(t, d) {
						if strings.HasPrefix(name, ".trust-stage-") {
							t.Errorf("%s holds a temporary file %s", d, name)
						}
					}
				}
			})
		}
	}
}

// sec90Files is every regular file directly in dir with its bytes (nil
// when dir is absent).
func sec90Files(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(raw)
	}
	return out
}

func sec90SameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// SEC-90 slice 4: every operation closes the directories and files it
// opens. The garbage collector is off while descriptors are counted, so an
// *os.File left to its finalizer counts as a leak.
func TestSEC90Slice4NodeClosesDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range append(sec90Slice4Ops(true), sec90Slice4Ops(false)...) {
		t.Run(r.Name, func(t *testing.T) {
			fx := r.Build(t)
			if err := fx.Read(); err != nil {
				t.Fatal(err)
			}
			gc := debug.SetGCPercent(-1)
			before := open()
			for range 20 {
				if err := fx.Read(); err != nil {
					t.Fatal(err)
				}
			}
			after := open()
			debug.SetGCPercent(gc)
			if after > before {
				t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
			}
		})
	}
	// Refusals close what they opened too: a group-readable node-ca.pem.
	t.Run("refused", func(t *testing.T) {
		x := newSEC90Trust(t)
		if err := os.Chmod(x.n.cfg.NodeCAFile, 0o640); err != nil {
			t.Fatal(err)
		}
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := open()
		for range 20 {
			if x.plan() == nil {
				t.Fatal("group-readable node-ca.pem accepted")
			}
		}
		if after := open(); after > before {
			t.Errorf("refusals: %d descriptors before, %d after", before, after)
		}
	})
}

// SEC-90 slice 4: the tool's writes keep their barriers and their order:
// the rebind record's new inode is fsynced before its name points at it,
// the state directory is fsynced once it does, and only then is
// node-ca.pem written the same way in its directory.
func TestSEC90TrustStageBarriers(t *testing.T) {
	x := newSEC90Trust(t)
	probe, err := os.Open(x.ca)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	state := x.n.cfg.StateDirectory
	record, pem := filepath.Join(state, NodeCARebindFile), x.n.cfg.NodeCAFile
	type barrier struct {
		what string
		// published is the inode of the record's name when the barrier ran.
		ino, published uint64
	}
	var mu sync.Mutex
	var out []barrier
	journalSyncHook = func(f *os.File) error {
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return err
		}
		b := barrier{ino: st.Ino}
		switch {
		case f.Name() == state:
			b.what, b.published = "state-dir", sec90Ino(t, record)
		case f.Name() == x.ca:
			b.what, b.published = "ca-dir", sec90Ino(t, pem)
		case filepath.Dir(f.Name()) == state:
			b.what, b.published = "state-file", sec90Ino(t, record)
		case filepath.Dir(f.Name()) == x.ca:
			b.what, b.published = "ca-file", sec90Ino(t, pem)
		default:
			return nil
		}
		// A second descriptor must be excluded until the CA directory sync.
		if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("configuration lock missing at %s (flock returned %v)", b.what, err)
		}
		mu.Lock()
		out = append(out, b)
		mu.Unlock()
		return nil
	}
	before := sec90Ino(t, pem)
	_, err = TrustStageApply(x.req, x.to)
	journalSyncHook = nil
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, b := range out {
		kinds = append(kinds, b.what)
	}
	if !slices.Equal(kinds, []string{"state-file", "state-dir", "ca-file", "ca-dir"}) {
		t.Fatalf("barriers %+v", out)
	}
	recordIno, pemIno := sec90Ino(t, record), sec90Ino(t, pem)
	switch {
	case out[0].ino != recordIno || out[0].published != 0:
		t.Errorf("the rebind record was not fsynced before it was published: %+v", out)
	case out[1].published != recordIno:
		t.Errorf("the state directory was fsynced before the record was published: %+v", out)
	case out[2].ino != pemIno || out[2].published != before:
		t.Errorf("node-ca.pem was not fsynced before it was published: %+v", out)
	case out[3].published != pemIno:
		t.Errorf("the node-ca.pem directory was fsynced before it was published: %+v", out)
	}
}

// SEC-90 slice 4: the tool checks the pinned state directory on its
// descriptor as it checked it by path: a directory closed to group and
// other. A refused apply writes nothing.
func TestSEC90TrustStageChecksStateOnDescriptor(t *testing.T) {
	x := newSEC90Trust(t)
	state := x.n.cfg.StateDirectory
	if err := os.Chmod(state, 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := TrustStageApply(x.req, x.to)
	if e := os.Chmod(state, 0o700); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(err, errTrustStageStateDirectory) {
		t.Fatalf("apply below a group-readable state directory: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, NodeCARebindFile)); !os.IsNotExist(err) {
		t.Error("the refused apply wrote the rebind record")
	}
	if !slices.Equal(readFile(t, x.n.cfg.NodeCAFile), x.original) {
		t.Error("the refused apply wrote node-ca.pem")
	}
	if _, err := TrustStageApply(x.req, x.to); err != nil {
		t.Fatalf("restored: %v", err)
	}
}
