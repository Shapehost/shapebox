//go:build linux

package hostruntime

// SEC-90 slice 4: the root helper's guest exec retirement family and its
// guest exec job journal act below descriptors. RetireExec pins the
// workspace once, reads, creates, renames and fsyncs the retirement state
// below the exec-retirement descriptor it holds from the first read to the
// receipt, and creates, reads and removes the guest exec records below the
// guest-exec journal it opens below the same pinned workspace. The readers
// (readExecRetirement, the lifecycle fence, VerifyExecRetirementHistory and
// VerifyExecTerminalMetadata) read below their pinned directory, and
// ExecJob creates, lists, reads, removes and fsyncs its job intents below
// the guest-exec-jobs descriptor. The writers race in writer mode and the
// readers in reader mode; each operation is checked with the opened
// directory (or the pinned workspace) moved away inside the call
// (execRetirementOpenedHook), on its descriptor checks, with a descriptor
// count with the garbage collector off, and its durable trace is compared
// with its path form's (sec90_slice4_path_forms_linux_test.go).

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// sec90Retirement is an exec manager whose workspace, root/<owner>, is
// below a hostpathtest root, with a genuine descriptor of its guest exec
// journal for planting records during a race.
type sec90Retirement struct {
	root, ws string
	m        *PersistentManager
	base     guestexec.Command
	s        *executiongrant.Signer
	execs    *os.File
	reject   int64
	seq      uint64
	retired  uint64
	n        int
	pending  *guestexec.RetirementCommand
}

func newSEC90Retirement(t *testing.T) *sec90Retirement {
	t.Helper()
	m, _, c, s := execFixture(t)
	root := hostpathtest.NewRoot(t)
	ws := filepath.Join(root, c.StartOperationID)
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	m.p.Workspace = ws
	lock, err := persistentLock(ws)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	dir, err := execDirectory(ws)
	if err != nil {
		t.Fatal(err)
	}
	return &sec90Retirement{root: root, ws: ws, m: m, base: c, s: s, execs: sec90Genuine(t, dir), reject: time.Now().UTC().Add(-30 * time.Minute).Unix()}
}

// plant publishes a completed version 2 exec, past its retention, below the
// genuine guest exec journal, and returns its retirement entry.
func (r *sec90Retirement) plant(id string) (guestexec.RetirementEntry, error) {
	c := r.base
	issued := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	c.ExecID, c.IssuedAt, c.ExpiresAt, c.RequestWindowUnix = id, issued, issued.Add(5*time.Minute), issued.Unix()
	hash, err := c.SHA256()
	if err != nil {
		return guestexec.RetirementEntry{}, err
	}
	in := guestExecIntent{Version: 2, ExecID: id, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: issued, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
	zero := 0
	result := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &zero, StartedAt: issued, CompletedAt: issued.Add(time.Second)}
	if err = writeExclusiveAt(r.execs, id+".intent.json", in); err == nil {
		err = writeExclusiveAt(r.execs, id+".result.json", result)
	}
	if err == nil {
		err = preserveExecTerminalAt(r.execs, in)
	}
	rh, _ := guestexec.ResultSHA256(result)
	return guestexec.RetirementEntry{ExecID: id, CommandSHA256: hash, StartOperationID: c.StartOperationID, RequestWindowUnix: c.RequestWindowUnix, ExpiresAt: c.ExpiresAt, ResultSHA256: rh, Status: "completed"}, err
}

// command is the next batch, retiring entries.
func (r *sec90Retirement) command(entries ...guestexec.RetirementEntry) guestexec.RetirementCommand {
	return guestexec.RetirementCommand{Version: 1, RetirementID: sec90ID(4000000 + int(r.seq)), OwnerOperationID: r.base.StartOperationID, NodeID: r.base.NodeID, NodeGenerationSHA256: r.base.NodeGenerationSHA256, Sequence: r.seq + 1, RetiredBefore: r.retired, RejectThroughUnix: r.reject, Entries: entries}
}

// grant signs the retirement c.
func (r *sec90Retirement) grant(c guestexec.RetirementCommand) (executiongrant.Grant, error) {
	hash, err := c.SHA256()
	if err != nil {
		return executiongrant.Grant{}, err
	}
	return r.s.SignExecRetirement(hash, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, time.Now().UTC())
}

// retire runs RetireExec for c (retireWith: through retire, the product's
// or the path form).
func (r *sec90Retirement) retire(c guestexec.RetirementCommand) (guestexec.RetirementReceipt, error) {
	return r.retireWith(c, r.m.RetireExec)
}

func (r *sec90Retirement) retireWith(c guestexec.RetirementCommand, retire func(context.Context, guestexec.RetirementCommand, executiongrant.Grant, string) (guestexec.RetirementReceipt, error)) (guestexec.RetirementReceipt, error) {
	g, err := r.grant(c)
	if err != nil {
		return guestexec.RetirementReceipt{}, err
	}
	receipt, err := retire(context.Background(), c, g, r.s.PublicKey())
	if err == nil {
		r.seq, r.retired = c.Sequence, receipt.RetiredCount
	}
	return receipt, err
}

// next plants one exec and returns the batch that retires it.
func (r *sec90Retirement) next() (guestexec.RetirementCommand, error) {
	r.n++
	e, err := r.plant(sec90ID(3000000 + r.n))
	return r.command(e), err
}

// batch retires one new exec, or retries the batch a race refused: a
// repeatable writer.
func (r *sec90Retirement) batch() error {
	if r.pending == nil {
		c, err := r.next()
		if err != nil {
			return err
		}
		r.pending = &c
	}
	_, err := r.retire(*r.pending)
	if err == nil {
		r.pending = nil
	}
	return err
}

// retired is a sec90Retirement whose first batch completed.
func sec90Retired(t *testing.T) *sec90Retirement {
	t.Helper()
	r := newSEC90Retirement(t)
	if err := r.batch(); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *sec90Retirement) state() string {
	return filepath.Join(r.ws, execRetirementFamily, "state.json")
}

// sec90RetirementOps are the slice's retirement writers and readers, each
// over its own fixture.
func sec90RetirementWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "exec-retirement", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			r := sec90Retired(t)
			return hostpathtest.Record{Root: r.ws, Target: r.state(), Refused: sec65Recovery, Writes: true, Read: r.batch}
		}},
		{Name: "guest-exec-job-start", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			j := newSEC90Jobs(t)
			n := 0
			return hostpathtest.Record{Root: j.root, Target: filepath.Join(j.root, guestJobFamily, j.c.JobID+".json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				n++
				c := j.c
				c.JobID = sec90ID(5000000 + n)
				defer sec90Collect(j.jobs, c.JobID+".json")
				return j.start(c)
			}}
		}},
		{Name: "guest-exec-job-expire", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			j := newSEC90Jobs(t)
			n := 0
			return hostpathtest.Record{Root: j.root, Target: filepath.Join(j.root, guestJobFamily, j.c.JobID+".json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				n++
				id := sec90ID(6000000 + n)
				defer sec90Collect(j.jobs, id+".json")
				if err := j.plantExpired(id); err != nil {
					return err
				}
				return j.observeAbsent()
			}}
		}},
	}
}

func sec90RetirementReaders() []hostpathtest.Reader {
	retired := func(read func(r *sec90Retirement) error) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			r := sec90Retired(t)
			return hostpathtest.Record{Root: r.ws, Target: r.state(), Refused: sec65Recovery, Read: func() error { return read(r) }}
		}
	}
	return []hostpathtest.Reader{
		{Name: "exec-retirement-read", NeedsRoot: true, Build: retired(func(r *sec90Retirement) error {
			s, err := readExecRetirement(r.ws)
			if err == nil && (s == nil || s.Receipt == nil || s.Command.Sequence != r.seq) {
				return fmt.Errorf("retirement state %+v", s)
			}
			return err
		})},
		{Name: "exec-retirement-fence", NeedsRoot: true, Build: retired(func(r *sec90Retirement) error { return execRetirementLifecycleFence(r.ws) })},
		{Name: "exec-retirement-history", NeedsRoot: true, Build: retired(func(r *sec90Retirement) error { return VerifyExecRetirementHistory(r.ws) })},
		{Name: "exec-terminal-metadata", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			r := newSEC90Retirement(t)
			e, err := r.plant(sec90ID(3000000))
			if err != nil {
				t.Fatal(err)
			}
			// The drain names the terminal by path: the pinned directory is
			// the terminal's own, so it is the race root.
			path := filepath.Join(r.ws, "guest-exec", e.ExecID+".terminal.json")
			return hostpathtest.Record{Root: filepath.Dir(path), Target: path, Refused: sec65Recovery, Read: func() error { return VerifyExecTerminalMetadata(path) }}
		}},
	}
}

// No slice 4 writer or reader is a known loser: each pins its directory
// once and acts below it.
func TestSEC90AncestorAndRootRacesAgainstRetirementWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90RetirementWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstRetirementReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90RetirementReaders(), nil)
}

// sec90Jobs is a job manager whose workspace is a hostpathtest root, with a
// genuine descriptor of its job journal.
type sec90Jobs struct {
	root string
	m    *PersistentManager
	c    guestexecjob.Command
	s    *executiongrant.Signer
	jobs *os.File
}

func newSEC90Jobs(t *testing.T) *sec90Jobs {
	t.Helper()
	m, c, s := jobFixture(t, &fakeJobGuest{})
	root := hostpathtest.NewRoot(t)
	m.p.Workspace = root
	lock, err := persistentLock(root)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	t.Cleanup(func() { lock.Close() })
	j := &sec90Jobs{root: root, m: m, c: c, s: s}
	if err = j.start(c); err != nil {
		t.Fatal(err)
	}
	j.jobs = sec90Genuine(t, filepath.Join(root, guestJobFamily))
	return j
}

func (j *sec90Jobs) grant(action string, c guestexecjob.Command) (executiongrant.Grant, error) {
	hash, err := c.SHA256()
	if err != nil {
		return executiongrant.Grant{}, err
	}
	return j.s.SignExecJob(executiongrant.ExecJobScope(action), hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now().UTC())
}

// start starts the job c, which publishes its intent.
func (j *sec90Jobs) start(c guestexecjob.Command) error {
	g, err := j.grant(guestexecjob.ActionStart, c)
	if err != nil {
		return err
	}
	o, err := j.m.ExecJob(context.Background(), guestexecjob.ActionStart, c, g, j.s.PublicKey())
	if err == nil && o.State != guestexecjob.StateRunning {
		return fmt.Errorf("start %s %s", o.State, o.ErrorCode)
	}
	return err
}

// observeAbsent observes a job never started: the inventory runs (and
// removes expired intents) and the call is refused as job_not_found.
func (j *sec90Jobs) observeAbsent() error {
	c := j.c
	c.JobID = strings.Repeat("9", 32)
	g, err := j.grant(guestexecjob.ActionObserve, c)
	if err != nil {
		return err
	}
	o, err := j.m.ExecJob(context.Background(), guestexecjob.ActionObserve, c, g, j.s.PublicKey())
	if err == nil && o.ErrorCode != guestexecjob.ErrorJobNotFound {
		return fmt.Errorf("observe %s %s", o.State, o.ErrorCode)
	}
	return err
}

// plantExpired publishes an intent past its retention below the genuine
// job journal.
func (j *sec90Jobs) plantExpired(id string) error {
	now := time.Now().UTC()
	return writeExclusiveAt(j.jobs, id+".json", guestJobIntent{Version: 1, JobID: id, CommandSHA256: strings.Repeat("9", 64), StartOperationID: j.c.StartOperationID, AgentEpoch: strings.Repeat("e", 32), StartedAt: now.Add(-2 * time.Hour), RetainUntil: now.Add(-time.Hour)})
}

// sec90OnOpen installs execRetirementOpenedHook: the first time a product
// call opens the directory named opened, the directory move is renamed to
// move+"-opened" and, when build is set, build makes a new tree at move
// from the moved one. It returns the moved path.
func sec90OnOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	execRetirementOpenedHook = func(d *os.File) {
		if d.Name() != opened {
			return
		}
		once.Do(func() {
			if err := os.Rename(move, moved); err != nil {
				t.Error(err)
				return
			}
			if build != nil {
				build(moved)
			}
		})
	}
	t.Cleanup(func() { execRetirementOpenedHook = nil })
	return moved
}

// sec90CopyTree copies the tree from to to (directories 0700, files 0600,
// as root), then writes bytes that are not a record at each relative path
// in garbage (replacing the copied file, or adding one).
func sec90CopyTree(t *testing.T, from, to string, garbage ...string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.Mkdir(dst, 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, raw, 0o600)
	})
	for _, rel := range garbage {
		if err == nil {
			err = os.WriteFile(filepath.Join(to, rel), []byte("not a record"), 0o600)
		}
	}
	if err != nil {
		t.Error(err)
	}
}

// sec90Tree is every file below dir with its bytes ("" for a directory).
func sec90Tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out[rel+"/"] = ""
			return nil
		}
		raw, err := os.ReadFile(p)
		out[rel] = string(raw)
		return err
	})
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sec90NoBarrierAt records the durable operations of run and fails when a
// barrier (fsync or directory fsync) lands below path, the tree a product
// call must not act on.
func sec90NoBarrierAt(t *testing.T, path string, run func() error) error {
	t.Helper()
	var mu sync.Mutex
	var bad []string
	durableHook = func(op durableOp) error {
		if !op.Done || op.FD < 0 {
			return nil
		}
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
		if err == nil && (target == path || strings.HasPrefix(target, path+"/")) {
			mu.Lock()
			bad = append(bad, op.Kind+" "+op.Label+" on "+target)
			mu.Unlock()
		}
		return nil
	}
	err := run()
	durableHook = nil
	if len(bad) != 0 {
		t.Errorf("barriers at the path: %v", bad)
	}
	return err
}

// SEC-90 slice 4: every retirement and job operation acts below the
// directory it opened. The opened directory (or the pinned workspace) is
// moved away inside the call; a copy takes its path ("replaced": its
// records are not records where a read by path would notice, or identical
// where a write by path would change them) or nothing does ("missing").
// The operation must succeed, change only the moved tree, leave the tree
// at the path as it was, and make no barrier on it.
func TestSEC90Slice4ActsBelowOpenedDirectory(t *testing.T) {
	type moveCase struct {
		name string
		// phases lists the phases the case runs ("replaced", "missing").
		phases []string
		// setup returns the operation, the directory whose open moves,
		// the path moved, the names a replacement copy garbles, and a
		// check of the moved tree after the operation.
		setup func(t *testing.T) (run func() error, opened, move string, garbage []string, check func(t *testing.T, moved string))
	}
	both := []string{"replaced", "missing"}
	retireNext := func(t *testing.T, r *sec90Retirement) func() error {
		c, err := r.next()
		if err != nil {
			t.Fatal(err)
		}
		return func() error { _, err := r.retire(c); return err }
	}
	receiptAt := func(seq uint64) func(t *testing.T, moved string) {
		return func(t *testing.T, moved string) {
			raw, err := os.ReadFile(filepath.Join(moved, "state.json"))
			if err != nil || !strings.Contains(string(raw), `"receipt"`) || !strings.Contains(string(raw), fmt.Sprintf(`"sequence":%d`, seq)) {
				t.Errorf("the moved directory's state %q %v", raw, err)
			}
			if names := sec90DirNames(t, moved); !slices.Equal(names, []string{"state.json"}) {
				t.Errorf("the moved directory holds %v", names)
			}
		}
	}
	cases := []moveCase{
		{"retire-first-state", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := newSEC90Retirement(t)
			dir := filepath.Join(r.ws, execRetirementFamily)
			return retireNext(t, r), dir, dir, nil, receiptAt(1)
		}},
		{"retire-next-state", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			dir := filepath.Join(r.ws, execRetirementFamily)
			return retireNext(t, r), dir, dir, nil, receiptAt(2)
		}},
		{"retire-guest-exec", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			run := retireNext(t, r)
			dir := filepath.Join(r.ws, "guest-exec")
			id := sec90ID(3000000 + r.n)
			garbage := []string{id + ".intent.json", id + ".result.json", id + ".terminal.json"}
			return run, dir, dir, garbage, func(t *testing.T, moved string) {
				if names := sec90DirNames(t, moved); len(names) != 0 {
					t.Errorf("the opened journal still holds %v", names)
				}
			}
		}},
		// The workspace moves when the retirement directory is opened: the
		// guest exec journal is created below the pinned workspace, and its
		// barrier is made through it.
		{"retire-workspace", []string{"replaced"}, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			run := retireNext(t, r)
			return run, filepath.Join(r.ws, execRetirementFamily), r.ws, nil, func(t *testing.T, moved string) {
				receiptAt(2)(t, filepath.Join(moved, execRetirementFamily))
				if names := sec90DirNames(t, filepath.Join(moved, "guest-exec")); len(names) != 0 {
					t.Errorf("the pinned workspace's journal still holds %v", names)
				}
			}
		}},
		// The workspace moves right after RetireExec pins it, before the
		// retirement directory exists: the directory is created, and the
		// guest exec journal opened, below the pinned workspace.
		{"retire-first-workspace", []string{"replaced"}, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := newSEC90Retirement(t)
			run := retireNext(t, r)
			return run, r.ws, r.ws, nil, func(t *testing.T, moved string) {
				receiptAt(1)(t, filepath.Join(moved, execRetirementFamily))
				if names := sec90DirNames(t, filepath.Join(moved, "guest-exec")); len(names) != 0 {
					t.Errorf("the pinned workspace's journal still holds %v", names)
				}
			}
		}},
		{"read-promotes-pending", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			dir := filepath.Join(r.ws, execRetirementFamily)
			pending := sec90PendingSuccessor(t, r)
			return func() error {
					s, err := readExecRetirement(r.ws)
					if err == nil && (s == nil || s.Receipt != nil) {
						return fmt.Errorf("promoted %+v", s)
					}
					return err
				}, dir, dir, nil, func(t *testing.T, moved string) {
					raw, err := os.ReadFile(filepath.Join(moved, "state.json"))
					if err != nil || string(raw) != pending {
						t.Errorf("the pending state was not promoted in the opened directory: %q %v", raw, err)
					}
					if names := sec90DirNames(t, moved); !slices.Equal(names, []string{"state.json"}) {
						t.Errorf("the opened directory holds %v", names)
					}
				}
		}},
		{"fence", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			dir := filepath.Join(r.ws, execRetirementFamily)
			return func() error { return execRetirementLifecycleFence(r.ws) }, dir, dir, []string{"state.json"}, nil
		}},
		{"history", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			dir := filepath.Join(r.ws, execRetirementFamily)
			return func() error { return VerifyExecRetirementHistory(r.ws) }, dir, dir, []string{"state.json"}, nil
		}},
		// The workspace moves when the retirement directory is opened, and
		// the copy at its path still holds the retired exec's records: the
		// history checks the pinned workspace's guest exec journal.
		{"history-workspace", []string{"replaced"}, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := sec90Retired(t)
			id := sec90ID(3000000 + r.n)
			// The pinned workspace no longer holds them; its copy does.
			garbage := []string{filepath.Join("guest-exec", id+".intent.json"), filepath.Join("guest-exec", id+".terminal.json")}
			return func() error { return VerifyExecRetirementHistory(r.ws) }, filepath.Join(r.ws, execRetirementFamily), r.ws, garbage, nil
		}},
		{"terminal-metadata", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			r := newSEC90Retirement(t)
			e, err := r.plant(sec90ID(3000000))
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(r.ws, "guest-exec")
			return func() error { return VerifyExecTerminalMetadata(filepath.Join(dir, e.ExecID+".terminal.json")) }, dir, dir, []string{e.ExecID + ".intent.json", e.ExecID + ".result.json"}, nil
		}},
		{"job-start", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			j := newSEC90Jobs(t)
			c := j.c
			c.JobID = sec90ID(5000000)
			dir := filepath.Join(j.root, guestJobFamily)
			return func() error { return j.start(c) }, dir, dir, []string{j.c.JobID + ".json"}, func(t *testing.T, moved string) {
				if names := sec90DirNames(t, moved); !slices.Equal(names, slices.Sorted(slices.Values([]string{j.c.JobID + ".json", c.JobID + ".json"}))) {
					t.Errorf("the opened journal holds %v", names)
				}
			}
		}},
		{"job-expire", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			j := newSEC90Jobs(t)
			id := sec90ID(6000000)
			if err := j.plantExpired(id); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(j.root, guestJobFamily)
			return j.observeAbsent, dir, dir, nil, func(t *testing.T, moved string) {
				if names := sec90DirNames(t, moved); !slices.Equal(names, []string{j.c.JobID + ".json"}) {
					t.Errorf("the expired intent was not removed from the opened journal: %v", names)
				}
			}
		}},
	}
	for _, c := range cases {
		for _, phase := range c.phases {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				if os.Geteuid() != 0 {
					t.Skip("the journals require root-owned ancestors")
				}
				run, opened, move, garbage, check := c.setup(t)
				var copied map[string]string
				moved := sec90OnOpen(t, opened, move, func(moved string) {
					if phase == "replaced" {
						sec90CopyTree(t, moved, move, garbage...)
						copied = sec90Tree(t, move)
					}
				})
				if err := sec90NoBarrierAt(t, move, run); err != nil {
					t.Fatalf("operation: %v", err)
				}
				execRetirementOpenedHook = nil
				if _, err := os.Lstat(moved); err != nil {
					t.Fatalf("the hook did not move the opened directory: %v", err)
				}
				if got := sec90Tree(t, move); !maps.Equal(got, copied) {
					t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if check != nil {
					check(t, moved)
				}
			})
		}
	}
}

// sec90PendingSuccessor plants state.pending.json, the next batch's pending
// state, beside the committed state of r, as a crash after the pending
// state's create and before its rename leaves it. It returns its bytes.
func sec90PendingSuccessor(t *testing.T, r *sec90Retirement) string {
	t.Helper()
	old, err := readExecRetirement(r.ws)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.next()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(filepath.Join(r.ws, execRetirementFamily))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	next := &execRetirementState{Version: 1, Command: c}
	if !retirementTransition(old, next) {
		t.Fatal("not a successor")
	}
	if err = writeExclusiveAt(dir, "state.pending.json", next); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(r.ws, execRetirementFamily, "state.pending.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// SEC-90 slice 4: the retirement operations check the pinned directories
// on their descriptors as trusted checked them by path (root-owned, not
// group- or other-writable), and the job journal as createTrustedJournalAt
// checks it (also mode 0700). A refused writer leaves the directory as it
// was, and the restored tree is written again.
func TestSEC90Slice4ChecksOnDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	type check struct {
		mode  os.FileMode
		owner int
		want  error
	}
	rows := []struct {
		name   string
		build  func(t *testing.T) (string, func() error)
		checks []check
	}{
		{"exec-retirement-write", func(t *testing.T) (string, func() error) {
			r := sec90Retired(t)
			return filepath.Join(r.ws, execRetirementFamily), r.batch
		}, []check{{0o720, 0, errUntrustedNamespace}, {0o702, 0, errUntrustedNamespace}, {0o700, 1000, errUntrustedNamespace}}},
		{"exec-retirement-read", func(t *testing.T) (string, func() error) {
			r := sec90Retired(t)
			return filepath.Join(r.ws, execRetirementFamily), func() error { _, err := readExecRetirement(r.ws); return err }
		}, []check{{0o720, 0, errUntrustedNamespace}, {0o700, 1000, errUntrustedNamespace}}},
		{"exec-retirement-fence", func(t *testing.T) (string, func() error) {
			r := sec90Retired(t)
			return filepath.Join(r.ws, execRetirementFamily), func() error { return execRetirementLifecycleFence(r.ws) }
		}, []check{{0o720, 0, errUntrustedNamespace}, {0o700, 1000, errUntrustedNamespace}}},
		{"exec-retirement-history", func(t *testing.T) (string, func() error) {
			r := sec90Retired(t)
			return filepath.Join(r.ws, execRetirementFamily), func() error { return VerifyExecRetirementHistory(r.ws) }
		}, []check{{0o720, 0, errUntrustedNamespace}, {0o700, 1000, errUntrustedNamespace}}},
		{"guest-exec-job", func(t *testing.T) (string, func() error) {
			j := newSEC90Jobs(t)
			n := 0
			return filepath.Join(j.root, guestJobFamily), func() error {
				n++
				c := j.c
				c.JobID = sec90ID(5000000 + n)
				return j.start(c)
			}
		}, []check{{0o720, 0, errUntrustedNamespace}, {0o750, 0, ErrRecoveryRequired}, {0o700, 1000, errUntrustedNamespace}}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir, run := row.build(t)
			for _, c := range row.checks {
				if err := os.Chmod(dir, c.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(dir, c.owner, c.owner); err != nil {
					t.Fatal(err)
				}
				before := sec90Tree(t, dir)
				err := run()
				after := sec90Tree(t, dir)
				if e := os.Chmod(dir, 0o700); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(dir, 0, 0); e != nil {
					t.Fatal(e)
				}
				if !errors.Is(err, c.want) {
					t.Errorf("mode %o owner %d: %v, want %v", c.mode, c.owner, err, c.want)
				}
				if !maps.Equal(before, after) {
					t.Errorf("mode %o owner %d: the refused operation changed the directory", c.mode, c.owner)
				}
				if err := run(); err != nil {
					t.Errorf("mode %o owner %d restored: %v", c.mode, c.owner, err)
				}
			}
		})
	}
}

// SEC-90 slice 4: every slice 4 operation closes the descriptors it opens.
// The garbage collector is off while descriptors are counted, so an
// *os.File left to its finalizer counts as a leak.
func TestSEC90Slice4ClosesDescriptors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range append(sec90RetirementWriters(), sec90RetirementReaders()...) {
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
	// The refusals close what they opened too.
	t.Run("refused", func(t *testing.T) {
		r := sec90Retired(t)
		dir := filepath.Join(r.ws, execRetirementFamily)
		if err := os.Chmod(dir, 0o720); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := open()
		for range 20 {
			if err := r.batch(); err == nil {
				t.Fatal("wrote below a group-writable directory")
			}
			if _, err := readExecRetirement(r.ws); err == nil {
				t.Fatal("read below a group-writable directory")
			}
			if VerifyExecRetirementHistory(r.ws) == nil || execRetirementLifecycleFence(r.ws) == nil {
				t.Fatal("accepted a group-writable directory")
			}
		}
		if after := open(); after > before {
			t.Errorf("refusals: %d descriptors before, %d after", before, after)
		}
	})
}

// sec90TraceOp is one durable operation of a trace: its kind and label,
// the workspace-relative path of its descriptor and the workspace tree
// (names only) when it ran.
type sec90TraceOp struct {
	kind, label, at, tree string
}

// sec90Slice4Trace runs op with durableHook recording every completed durable
// operation below ws.
func sec90Slice4Trace(t *testing.T, ws string, op func() error) []sec90TraceOp {
	t.Helper()
	var out []sec90TraceOp
	durableHook = func(o durableOp) error {
		if !o.Done || o.Err != nil {
			return nil
		}
		at := ""
		if o.FD >= 0 {
			target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", o.FD))
			if err != nil {
				return err
			}
			at, _ = filepath.Rel(ws, target)
		}
		var names []string
		_ = filepath.WalkDir(ws, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				rel, _ := filepath.Rel(ws, p)
				names = append(names, rel)
			}
			return nil
		})
		out = append(out, sec90TraceOp{o.Kind, o.Label, at, strings.Join(names, ",")})
		return nil
	}
	err := op()
	durableHook = nil
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SEC-90 slice 4: crash consistency is unchanged. Each operation and its
// path form (the base's code, sec90_slice4_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// directory fsync and unlink, the directory each acts on, and the tree when
// it runs, which shows the renames between them) must be equal.
func TestSEC90Slice4BarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	// Each row builds a fixture and returns the operation in its product
	// and its path form. Both fixtures use the same names.
	rows := []struct {
		name string
		run  func(t *testing.T, path bool) (string, func() error)
	}{
		{"retire-first", func(t *testing.T, path bool) (string, func() error) {
			r := newSEC90Retirement(t)
			c, err := r.next()
			if err != nil {
				t.Fatal(err)
			}
			return r.ws, func() error { _, err := r.retireWith(c, sec90Retire(r, path)); return err }
		}},
		{"retire-next", func(t *testing.T, path bool) (string, func() error) {
			r := sec90Retired(t)
			c, err := r.next()
			if err != nil {
				t.Fatal(err)
			}
			return r.ws, func() error { _, err := r.retireWith(c, sec90Retire(r, path)); return err }
		}},
		{"retire-replay", func(t *testing.T, path bool) (string, func() error) {
			r := sec90Retired(t)
			c, err := r.next()
			if err != nil {
				t.Fatal(err)
			}
			// The pending state is durable and one record is already gone,
			// as an interrupted retirement leaves them.
			old, err := readExecRetirement(r.ws)
			if err != nil {
				t.Fatal(err)
			}
			if err = writeExecRetirement(r.ws, old, &execRetirementState{Version: 1, Command: c}); err != nil {
				t.Fatal(err)
			}
			if err = unlinkJournalAt(r.execs, c.Entries[0].ExecID+".result.json"); err != nil {
				t.Fatal(err)
			}
			return r.ws, func() error { _, err := r.retireWith(c, sec90Retire(r, path)); return err }
		}},
		{"read-promote", func(t *testing.T, path bool) (string, func() error) {
			r := sec90Retired(t)
			sec90PendingSuccessor(t, r)
			return r.ws, func() error {
				read := readExecRetirement
				if path {
					read = sec90PathReadExecRetirement
				}
				_, err := read(r.ws)
				return err
			}
		}},
		{"read-committed", func(t *testing.T, path bool) (string, func() error) {
			r := sec90Retired(t)
			return r.ws, func() error {
				read := readExecRetirement
				if path {
					read = sec90PathReadExecRetirement
				}
				_, err := read(r.ws)
				return err
			}
		}},
		{"job-journal", func(t *testing.T, path bool) (string, func() error) {
			j := newSEC90Jobs(t)
			id, intent := sec90ID(6000000), sec90ID(5000000)
			if err := j.plantExpired(id); err != nil {
				t.Fatal(err)
			}
			in := guestJobIntent{Version: 1, JobID: intent, CommandSHA256: strings.Repeat("9", 64), StartOperationID: j.c.StartOperationID, AgentEpoch: strings.Repeat("e", 32), StartedAt: time.Now().UTC(), RetainUntil: time.Now().UTC().Add(time.Hour)}
			// What ExecJob does to its journal on a start: create and
			// check it, the inventory (which removes the expired intent),
			// and the new intent.
			if path {
				return j.root, func() error {
					dir, err := sec90PathGuestJobDirectory(j.root)
					if err == nil {
						_, err = sec90PathGuestJobInventory(dir, time.Now().UTC())
					}
					if err == nil {
						err = writeExclusive(dir, intent+".json", in)
					}
					return err
				}
			}
			return j.root, func() error {
				journal, err := createTrustedJournalAt(j.root, guestJobFamily)
				if err != nil {
					return err
				}
				defer journal.Close()
				if _, err = guestJobInventoryAt(journal, time.Now().UTC()); err == nil {
					err = writeExclusiveAt(journal, intent+".json", in)
				}
				return err
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			for i, path := range []bool{false, true} {
				ws, run := row.run(t, path)
				traces[i] = sec90Slice4Trace(t, ws, run)
			}
			if len(traces[0]) == 0 {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
	// The job journal as ExecJob runs it has the same trace as its pieces.
	t.Run("job-start", func(t *testing.T) {
		j := newSEC90Jobs(t)
		c := j.c
		c.JobID = sec90ID(5000000)
		trace := sec90Slice4Trace(t, j.root, func() error { return j.start(c) })
		var kinds []string
		for _, op := range trace {
			kinds = append(kinds, op.kind+" "+op.label+" "+op.at)
		}
		want := []string{"dirfsync dir:state .", "create exclusive:" + c.JobID + ".json ", "write exclusive:" + c.JobID + ".json " + guestJobFamily + "/" + c.JobID + ".json", "fsync exclusive:" + c.JobID + ".json " + guestJobFamily + "/" + c.JobID + ".json", "dirfsync dir:" + guestJobFamily + " " + guestJobFamily}
		if !slices.Equal(kinds, want) {
			t.Errorf("start trace %q, want %q", kinds, want)
		}
	})
}

// sec90Retire is RetireExec of r's manager, or its path form.
func sec90Retire(r *sec90Retirement, path bool) func(context.Context, guestexec.RetirementCommand, executiongrant.Grant, string) (guestexec.RetirementReceipt, error) {
	if !path {
		return r.m.RetireExec
	}
	return func(ctx context.Context, c guestexec.RetirementCommand, g executiongrant.Grant, public string) (guestexec.RetirementReceipt, error) {
		return sec90PathRetireExec(r.m, ctx, c, g, public)
	}
}

// SEC-90 slice 4: execRetirementOpenedHook is a test seam: declared once in
// a product file without a value, and never assigned or addressed by a
// product file.
func TestSEC90ExecRetirementHookSeamIsOnlyInstalledByTests(t *testing.T) {
	sec90HookSeamOnlyInTests(t, "execRetirementOpenedHook")
}

// SEC-90 slice 4: an exec retirement directory exchanged with a relative
// symlink that stays beneath the workspace (RESOLVE_BENEATH alone would
// not refuse it) is never followed by the retirement writer.
func TestSEC90RetirementWriterRefusesSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := sec90Retired(t)
	dir := filepath.Join(r.ws, execRetirementFamily)
	other := filepath.Join(r.ws, "exec-retirement-other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(r.root, "alt")
	if err := os.Symlink(filepath.Join(filepath.Base(r.ws), "exec-retirement-other"), alt); err != nil {
		t.Fatal(err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if err := r.batch(); err != nil && !sec65Recovery(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published a state through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// sec90HookSeamOnlyInTests requires the package variable hook to be a test
// seam: declared once in a product file without a value, and never
// assigned or addressed by a product file.
func sec90HookSeamOnlyInTests(t *testing.T, hook string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for _, id := range n.Names {
					if id.Name == hook {
						declared++
						if len(n.Values) != 0 {
							t.Errorf("%s: declared with a value", fset.Position(id.Pos()))
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name == hook {
						t.Errorf("%s: a product file assigns the hook", fset.Position(id.Pos()))
					}
				}
			case *ast.UnaryExpr:
				if id, ok := n.X.(*ast.Ident); ok && n.Op == token.AND && id.Name == hook {
					t.Errorf("%s: a product file takes the hook's address", fset.Position(id.Pos()))
				}
			}
			return true
		})
	}
	if declared != 1 {
		t.Errorf("%s is declared %d times, want 1", hook, declared)
	}
}

// SEC-90 slice 4: RetireExec checks the workspace it pinned on its
// descriptor, not only its path. Right after the pin the workspace is moved
// away and made group-writable, and a trusted copy takes its path: the
// retirement refuses, whether its directory is still to be created
// ("first", createTrustedBeneath's check) or exists ("next", the
// retirement directory's check), and neither tree changes.
func TestSEC90RetirementChecksPinnedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, name := range []string{"first", "next"} {
		t.Run(name, func(t *testing.T) {
			r := newSEC90Retirement(t)
			if name == "next" {
				r = sec90Retired(t)
			}
			c, err := r.next()
			if err != nil {
				t.Fatal(err)
			}
			var copied map[string]string
			moved := sec90OnOpen(t, r.ws, r.ws, func(moved string) {
				sec90CopyTree(t, moved, r.ws)
				copied = sec90Tree(t, r.ws)
				if err := os.Chmod(moved, 0o720); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(func() { os.Chmod(moved, 0o700) })
			_, err = r.retire(c)
			execRetirementOpenedHook = nil
			if !errors.Is(err, errUntrustedNamespace) {
				t.Fatalf("retirement below a group-writable pinned workspace: %v", err)
			}
			for _, d := range []string{moved, r.ws} {
				if got := sec90Tree(t, d); !maps.Equal(got, copied) {
					t.Errorf("%s changed:\n  was %v\n  now %v", d, copied, got)
				}
			}
		})
	}
}
