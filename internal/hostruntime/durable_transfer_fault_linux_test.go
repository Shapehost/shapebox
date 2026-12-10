//go:build linux

package hostruntime

// M5-05 power-loss and I/O-error matrices for the hostruntime journals that
// drive checkpoint ownership transfer (follows #331 and #439 for the
// checkpoint store). For every sequence in hjSequences:
//
//   - power loss at every durable operation of an uninterrupted run;
//   - an interruption (errHJAbort, no I/O error) before every operation, then
//     a same-process replay (the control plane's retry) under the continuing
//     durable model, then power loss at every point of both;
//   - EIO and ENOSPC before every operation and EIO after every namespace
//     operation and fsync took effect (ambiguous commit), then the replay.
//
// Invariants, checked in every power-loss state:
//
//   - a payload file (memory or disk) may be missing only when the sequence's
//     deletion intent is present with its full bytes;
//   - a step that reported success is durable: the state is exactly the live
//     tree it reported against (unpublished staging ignored);
//   - a runtime starts only after its execution record and resume intent are
//     durable, and never twice;
//   - a replay either converges on a durable result that a lookup returns, or
//     fails closed with ErrRecoveryRequired.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
)

type hjFault struct {
	name  string
	index int
	after bool
	err   error
}

type hjOutcome struct {
	ops        []durableOp
	points     int
	states     int
	violations []string
	failClosed bool
	missed     bool // the fault index was never reached
	tolerated  bool // the first attempt succeeded despite the injected error
}

func hjPayloadIDs(t *testing.T, r *hjRecorder, dirs []string) map[hjID]bool {
	out := map[hjID]bool{}
	img := r.last
	for _, dir := range dirs {
		id := r.resolve(img, dir)
		if id == 0 {
			t.Fatalf("payload %s absent at start", dir)
		}
		var visit func(hjID)
		visit = func(id hjID) {
			n := img[id]
			if n.dir {
				for _, c := range n.names {
					visit(c)
				}
				return
			}
			out[id] = true
		}
		visit(id)
	}
	if len(dirs) > 0 && len(out) == 0 {
		t.Fatalf("payload %v has no files", dirs)
	}
	return out
}

func runHJ(t *testing.T, seq hjSequence, fault *hjFault) hjOutcome {
	t.Helper()
	fx := seq.build(t)
	roots := hjDedupeRoots(fx.roots)
	r := newHJRecorder(t, roots, fx.exclude...)
	defer r.close()
	fx.rec = r
	payload := hjPayloadIDs(t, r, fx.payload)
	var out hjOutcome
	reached := false
	if fault != nil {
		r.fault = func(i int, op durableOp, after bool) error {
			if i != fault.index || after != fault.after {
				return nil
			}
			reached = true
			return fault.err
		}
	}
	uninstall := r.install()
	digest, err := fx.attempt(true)
	r.point(fmt.Sprintf("return#1 err=%v", err), err == nil)
	if fault != nil {
		r.fault = nil
		switch {
		case !reached:
			out.missed = true
		case err == nil:
			out.tolerated = true
		default:
			digest, err = hjReplay(fx)
			r.point(fmt.Sprintf("return#2 err=%v", err), err == nil)
		}
	}
	uninstall()
	out.ops = r.ops
	out.violations = append(out.violations, fx.extra...)
	if fx.starts != nil && *fx.starts > 1 {
		out.violations = append(out.violations, fmt.Sprintf("runtime started %d times", *fx.starts))
	}
	if err != nil {
		if fault == nil || !fx.refused(err) {
			out.violations = append(out.violations, fmt.Sprintf("replay neither completed nor refused recovery-required: %v", err))
		}
		out.failClosed = true
	} else if got, found, lerr := fx.lookup(); lerr != nil || !found || got != digest {
		out.violations = append(out.violations, fmt.Sprintf("reported result not returned by lookup: found=%v err=%v", found, lerr))
	}
	out.points = len(r.points)
	for _, p := range r.points {
		intentData := map[string]string{}
		for _, path := range fx.intents {
			if id := r.resolve(p.v, path); id != 0 && p.v[id] != nil && p.v[id].data != "" {
				intentData[path] = p.v[id].data
			}
		}
		for _, c := range r.crashes(p) {
			out.states++
			reach := r.reachable(c.img)
			missing := 0
			for id := range payload {
				if !reach[id] {
					missing++
				}
			}
			if missing > 0 {
				ok := false
				for path, data := range intentData {
					if id := r.resolve(c.img, path); id != 0 && c.img[id] != nil && c.img[id].data == data {
						ok = true
					}
				}
				if !ok {
					out.violations = append(out.violations, fmt.Sprintf("%s: %d of %d payload files gone without a durable deletion intent", c.desc, missing, len(payload)))
				}
			}
			if fx.state != nil {
				img := c.img
				if v := fx.state(func(dir string) []string { return r.listing(img, dir) }); v != "" {
					out.violations = append(out.violations, fmt.Sprintf("%s: %s", c.desc, v))
				}
			}
			if p.success {
				if d := r.diffDurable(c, p.v); d != "" {
					out.violations = append(out.violations, fmt.Sprintf("%s: reported success is not durable: %s", c.desc, d))
				}
			}
		}
	}
	return out
}

// hjReplay is the control plane's retry: a durable result is looked up first,
// otherwise the step is prepared and executed again.
func hjReplay(fx *hjFixture) (string, error) {
	if digest, found, err := fx.lookup(); err == nil && found {
		return digest, nil
	}
	return fx.attempt(false)
}

func hjDedupeRoots(roots []string) []string {
	var out []string
	for i, a := range roots {
		nested := false
		for j, b := range roots {
			if i != j && a != b && strings.HasPrefix(filepath.Clean(a)+"/", filepath.Clean(b)+"/") {
				nested = true
			}
			if j < i && a == b {
				nested = true
			}
		}
		if !nested {
			out = append(out, filepath.Clean(a))
		}
	}
	return out
}

func hjSelected(t *testing.T) []hjSequence {
	want := os.Getenv("SHAPEBOX_HJ_SEQUENCES")
	if want == "" {
		return hjSequences
	}
	var out []hjSequence
	for _, s := range append(slices.Clone(hjSequences), hjOptInSequences...) {
		for _, w := range strings.Split(want, ",") {
			if s.name == w {
				out = append(out, s)
			}
		}
	}
	return out
}

func hjReport(t *testing.T, name string, o hjOutcome) {
	t.Helper()
	if len(o.violations) == 0 {
		return
	}
	sort.Strings(o.violations)
	n := len(o.violations)
	if len(o.violations) > 8 {
		o.violations = o.violations[:8]
	}
	t.Errorf("%s: %d violations, e.g.\n  %s", name, n, strings.Join(o.violations, "\n  "))
}

func TestHostruntimeTransferPowerLossAtEveryDurableBoundary(t *testing.T) {
	for _, seq := range hjSelected(t) {
		t.Run(seq.name, func(t *testing.T) {
			o := runHJ(t, seq, nil)
			hjReport(t, seq.name, o)
			kinds := map[string]int{}
			for _, op := range o.ops {
				kinds[op.Kind]++
			}
			t.Logf("%s: %d operations %v, %d points, %d power-loss states, %d violations", seq.name, len(o.ops), kinds, o.points, o.states, len(o.violations))
			if len(o.ops) == 0 {
				t.Fatal("sequence performed no journal operation through the seam")
			}
		})
	}
}

func hjFaults(ops []durableOp) []hjFault {
	var out []hjFault
	for i, op := range ops {
		if op.Kind != "write" {
			out = append(out, hjFault{fmt.Sprintf("abort#%d %s %s", i, op.Kind, op.Label), i, false, errHJAbort})
		}
		out = append(out, hjFault{fmt.Sprintf("EIO#%d %s %s", i, op.Kind, op.Label), i, false, unix.EIO})
		switch op.Kind {
		case "write", "create", "mkdir", "rename", "link", "fsync":
			out = append(out, hjFault{fmt.Sprintf("ENOSPC#%d %s %s", i, op.Kind, op.Label), i, false, unix.ENOSPC})
		}
		switch op.Kind {
		case "create", "rename", "link", "unlink", "rmdir", "mkdir", "fsync", "dirfsync", "truncate":
			out = append(out, hjFault{fmt.Sprintf("EIO-after#%d %s %s", i, op.Kind, op.Label), i, true, unix.EIO})
		}
	}
	return out
}

func TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary(t *testing.T) {
	stride := 1
	if s, err := strconv.Atoi(os.Getenv("SHAPEBOX_HJ_STRIDE")); err == nil && s > 1 {
		stride = s
	}
	for _, seq := range hjSelected(t) {
		t.Run(seq.name, func(t *testing.T) {
			base := runHJ(t, seq, nil)
			hjReport(t, "base", base)
			faults := hjFaults(base.ops)
			var injected, states, failClosed, missed, tolerated, bad int
			for i, f := range faults {
				if i%stride != 0 {
					continue
				}
				f := f
				o := runHJ(t, seq, &f)
				injected++
				states += o.states
				if o.missed {
					missed++
				}
				if o.tolerated {
					tolerated++
				}
				if o.failClosed {
					failClosed++
				}
				if len(o.violations) > 0 {
					bad++
					hjReport(t, f.name, o)
				}
			}
			t.Logf("%s: %d injections, %d power-loss states, %d failing injections, %d retries failed closed, %d tolerated, %d not reached", seq.name, injected, states, bad, failClosed, tolerated, missed)
		})
	}
}

// ---- focused, revert-sensitive replay tests ----

type hjOpLog struct {
	ops []durableOp
	ino []uint64
}

func hjLogOps(t *testing.T, run func() error) (*hjOpLog, error) {
	t.Helper()
	log := &hjOpLog{}
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	durableHook = func(op durableOp) error {
		if op.Done && op.Err == nil {
			var st unix.Stat_t
			var ino uint64
			if op.FD >= 0 && unix.Fstat(op.FD, &st) == nil {
				ino = st.Ino
			}
			log.ops = append(log.ops, op)
			log.ino = append(log.ino, ino)
		}
		return nil
	}
	defer func() { durableHook = nil }()
	return log, run()
}

func hjInode(t *testing.T, path string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func (l *hjOpLog) dirSynced(ino uint64) bool {
	for i, op := range l.ops {
		if op.Kind == "dirfsync" && l.ino[i] == ino {
			return true
		}
	}
	return false
}

func hjRootDir(t *testing.T, names ...string) (string, int) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.Mkdir(filepath.Join(root, n), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return root, fd
}

// A replay that finds an existing record must make its directory entry
// durable before it reports success or the caller acts on it. Each row first
// publishes the record with the real writer, then replays it and requires a
// directory barrier on the record's own directory.
func TestJournalReplayReportsSuccessOnlyAfterADirectoryBarrier(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned journals require root")
	}
	record := map[string]string{"k": "v"}
	rows := []struct {
		name string
		run  func(t *testing.T) (dir string, replay func() error)
	}{
		{"retirementWriteExactFrom", func(t *testing.T) (string, func() error) {
			root, fd := hjRootDir(t, "persistent-checkpoints", "checkpoint-resume-retirements")
			if err := retirementWriteExact(fd, "persistent-checkpoints", "a.json", record); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "persistent-checkpoints"), func() error { return retirementWriteExact(fd, "persistent-checkpoints", "a.json", record) }
		}},
		{"readJournalMode", func(t *testing.T) (string, func() error) {
			root, _ := hjRootDir(t, "persistent-checkpoints")
			dir := filepath.Join(root, "persistent-checkpoints")
			if err := writeExclusive(dir, "a.json", record); err != nil {
				t.Fatal(err)
			}
			return dir, func() error { _, err := readJournalMode(filepath.Join(dir, "a.json"), true); return err }
		}},
		{"readCheckpointCleanupFile", func(t *testing.T) (string, func() error) {
			root, _ := hjRootDir(t, "checkpoint-transition-deletions")
			dir := filepath.Join(root, "checkpoint-transition-deletions")
			if err := writeExclusive(dir, "intent.json", record); err != nil {
				t.Fatal(err)
			}
			return dir, func() error { _, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json")); return err }
		}},
		{"writeColdRecoveryExact", func(t *testing.T) (string, func() error) {
			root, _ := hjRootDir(t, "checkpoint-cold-launch-recovery")
			dir := filepath.Join(root, "checkpoint-cold-launch-recovery")
			if err := writeColdRecoveryExact(dir, "drained.json", record); err != nil {
				t.Fatal(err)
			}
			return dir, func() error { return writeColdRecoveryExact(dir, "drained.json", record) }
		}},
		{"ordinaryReadAt", func(t *testing.T) (string, func() error) {
			root, fd := hjRootDir(t, "persistent-checkpoints", "ordinary-resume-recovery")
			if err := retirementWriteExactFrom(fd, "persistent-checkpoints", "a.ordinary-terminal.json", record, "ordinary-resume-recovery"); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "persistent-checkpoints"), func() error {
				var out map[string]string
				return ordinaryReadAt(fd, "persistent-checkpoints", "a.ordinary-terminal.json", &out)
			}
		}},
		{"ordinaryCleanupRead", func(t *testing.T) (string, func() error) {
			root, fd := hjRootDir(t)
			if err := ordinaryCleanupWrite(fd, "a.plan.json", record); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, OrdinaryResumeCleanupFamily), func() error {
				var out map[string]string
				return ordinaryCleanupRead(fd, "a.plan.json", &out)
			}
		}},
		{"projection", func(t *testing.T) (string, func() error) {
			root, _ := hjRootDir(t, "persistent-checkpoints")
			dir := filepath.Join(root, "persistent-checkpoints")
			if err := writeExclusive(dir, strings.Repeat("a", 32)+".unknown-family.json", record); err != nil {
				t.Fatal(err)
			}
			// The barrier precedes every record read, so it is observable even
			// though this record is refused afterwards.
			return dir, func() error {
				readCheckpointAccountingProjectionBound(t.Context(), root, strings.Repeat("0", 64), runtimeprofile.Shape{})
				return nil
			}
		}},
		{"ownershipWrite (control)", func(t *testing.T) (string, func() error) {
			root, _ := hjRootDir(t)
			work, dir, err := ownershipDir(root, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { dir.Close(); work.Close() })
			name := strings.Repeat("a", 32) + ".prepared.json"
			if err = ownershipWrite(dir, name, record); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "persistent-ownership"), func() error { return ownershipWrite(dir, name, record) }
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir, replay := row.run(t)
			log, err := hjLogOps(t, replay)
			if err != nil {
				t.Fatal("replay", err)
			}
			if !log.dirSynced(hjInode(t, dir)) {
				t.Fatalf("replay reported success without a directory barrier on %s: %v", dir, log.ops)
			}
		})
	}
}

// After a failed data fsync Linux may report the next fsync of the same inode
// as successful although the bytes never reached the disk, while the page
// cache keeps returning them. A record whose data fsync failed must therefore
// never be accepted by a replay, which compares (and re-fsyncs) those bytes.
func TestJournalFailedDataFsyncIsNeverAcceptedOnReplay(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned journals require root")
	}
	record := map[string]string{"k": "v"}
	rows := []struct {
		name  string
		write func(t *testing.T) (write func() error, replay func() error)
	}{
		{"writeColdRecoveryExact", func(t *testing.T) (func() error, func() error) {
			root, _ := hjRootDir(t, "checkpoint-cold-launch-recovery")
			dir := filepath.Join(root, "checkpoint-cold-launch-recovery")
			w := func() error { return writeColdRecoveryExact(dir, "drained.json", record) }
			return w, w
		}},
		{"writeExclusive then readJournalMode", func(t *testing.T) (func() error, func() error) {
			root, _ := hjRootDir(t, "persistent-checkpoints")
			dir := filepath.Join(root, "persistent-checkpoints")
			return func() error { return writeExclusive(dir, "a.json", record) }, func() error {
				raw, err := readJournalMode(filepath.Join(dir, "a.json"), true)
				var out map[string]string
				if err == nil {
					err = decode(raw, &out)
				}
				return err
			}
		}},
		{"writeExclusive then readCheckpointCleanupFile", func(t *testing.T) (func() error, func() error) {
			root, _ := hjRootDir(t, "checkpoint-transition-deletions")
			dir := filepath.Join(root, "checkpoint-transition-deletions")
			return func() error { return writeExclusive(dir, "intent.json", record) }, func() error {
				raw, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
				var out map[string]string
				if err == nil {
					err = decode(raw, &out)
				}
				return err
			}
		}},
		{"ownershipWrite", func(t *testing.T) (func() error, func() error) {
			root, _ := hjRootDir(t)
			work, dir, err := ownershipDir(root, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { dir.Close(); work.Close() })
			name := strings.Repeat("a", 32) + ".launched.json"
			w := func() error { return ownershipWrite(dir, name, record) }
			return w, w
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			write, replay := row.write(t)
			injected := false
			durableHook = func(op durableOp) error {
				// The first data fsync runs but reports EIO: the bytes are in
				// the page cache and the error has been consumed.
				if op.Done && op.Kind == "fsync" && !injected {
					injected = true
					return unix.EIO
				}
				return nil
			}
			err := write()
			durableHook = nil
			if !injected || !errors.Is(err, unix.EIO) {
				t.Fatal("injected fsync failure not reported", err, injected)
			}
			if err = replay(); err == nil {
				t.Fatal("replay accepted a record whose data fsync failed")
			}
		})
	}
}

// A replay that finds the tree already quarantined (the previous attempt was
// interrupted right after the rename) must fsync both parents before the
// receipt, the ownership commit or any payload unlink depends on the rename.
func TestQuarantineReplayFsyncsBothParents(t *testing.T) {
	for _, name := range []string{"resume-retirement", "transition-never", "ordinary-disposal", "transition-ambiguous"} {
		t.Run(name, func(t *testing.T) {
			var seq hjSequence
			for _, s := range hjSequences {
				if s.name == name {
					seq = s
				}
			}
			fx := seq.build(t)
			interrupted := false
			durableHook = func(op durableOp) error {
				// Interrupt after the rename took effect, before its barriers.
				if op.Done && op.Kind == "rename" && op.Label == "quarantine" && !interrupted {
					interrupted = true
					return errHJAbort
				}
				return nil
			}
			_, err := fx.attempt(true)
			durableHook = nil
			if !interrupted || err == nil {
				t.Fatal("rename not interrupted", interrupted, err)
			}
			var labels []string
			log, err := hjLogOps(t, func() error { _, err := hjReplay(fx); return err })
			if err != nil {
				t.Fatal("replay", err)
			}
			for _, op := range log.ops {
				if op.Kind == "dirfsync" {
					labels = append(labels, op.Label)
				}
			}
			joined := "," + strings.Join(labels, ",") + ","
			if !strings.Contains(joined, ",quarantine-source,") || !strings.Contains(joined, ",quarantine,") {
				t.Fatalf("replay of an already quarantined tree did not fsync both parents: %v", labels)
			}
		})
	}
}
