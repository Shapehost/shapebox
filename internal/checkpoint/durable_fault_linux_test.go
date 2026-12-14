//go:build linux

package checkpoint

// M5-05 durability matrix: I/O error injection and simulated power loss at
// every checkpoint-store durable boundary (publication, the ownership steps,
// collection intent/unlink/receipt) plus the transition ownership-transfer
// steps. See durable_model_linux_test.go for the crash model.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func dfOwnership(dir string, m Manifest) []byte {
	b, err := os.ReadFile(filepath.Join(dir, m.CheckpointID+".ownership.json"))
	if err != nil {
		return nil
	}
	return b
}
func dfExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type dfReferenceRun struct {
	in    *dfInputs
	after map[string][]byte
}

var dfSequences = map[string][]string{"ordinary": dfOrdinary, "retry": dfRetry, "transition": dfTransition, "terminal": dfTerminal}

// dfCollectSteps are the collection steps; each keeps the ownership record.
var dfCollectSteps = map[string]bool{"collect": true, "retry-collect": true, "transition-collect": true, "terminal-collect": true}

var dfReferenceOnce sync.Once
var dfReferences map[string]*dfReferenceRun

// dfReference runs the sequences once to learn the exact next record bytes.
func dfReference(t *testing.T) map[string]*dfReferenceRun {
	dfReferenceOnce.Do(func() {
		dfReferences = map[string]*dfReferenceRun{}
		for name, seq := range dfSequences {
			s, root, m, _ := storeFixture(t)
			ref := &dfReferenceRun{in: &dfInputs{m: m}, after: map[string][]byte{}}
			for _, step := range seq {
				if _, e := dfStep(context.Background(), s, ref.in, step); e != nil {
					t.Fatalf("reference %s/%s: %v", name, step, e)
				}
				ref.after[step] = dfOwnership(root, m)
			}
			dfReferences[name] = ref
		}
	})
	if dfReferences == nil {
		t.Fatal("reference run failed")
	}
	return dfReferences
}

type dfScenario struct {
	t            *testing.T
	step         string
	parent       string
	in           *dfInputs
	sibling      Manifest
	siblingOwner []byte
	before       []byte
	after        []byte
	model        *dfModel
	base         *dfRecorder // the fully durable state before the step
}

func newDFScenario(t *testing.T, seqName, step string) *dfScenario {
	t.Helper()
	ref := dfReference(t)[seqName]
	seq := dfSequences[seqName]
	ctx := context.Background()
	s, root, m, _ := storeFixture(t)
	in := *ref.in
	sc := &dfScenario{t: t, step: step, parent: filepath.Dir(root), in: &in, model: newDFModel()}
	// An adjacent generation of the same machine shares the store root.
	sc.sibling = m
	sc.sibling.CheckpointID = strings.Repeat("9", 32)
	sc.sibling.Source.Generation = m.Source.Generation + 1
	if _, e := s.Publish(ctx, sc.sibling, faultSources()); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, sc.sibling.CheckpointID, sc.sibling.SHA256(), sourceProof(sc.sibling)); e != nil {
		t.Fatal(e)
	}
	sc.siblingOwner = dfOwnership(root, sc.sibling)
	for _, prior := range seq {
		if prior == step {
			break
		}
		if _, e := dfStep(ctx, s, sc.in, prior); e != nil {
			t.Fatal(prior, e)
		}
	}
	sc.before = dfOwnership(root, m)
	sc.after = ref.after[step]
	if dfCollectSteps[step] || step == "publish" {
		sc.after = sc.before
	}
	sc.base = newDFRecorder(t, sc.model, root)
	t.Cleanup(sc.base.close)
	return sc
}

// fresh materialises a recorded state into a new store directory. The caller
// releases it as soon as its crash states are enumerated: the payload is
// large and pinned inodes keep tmpfs pages alive.
func (sc *dfScenario) fresh(img dfImage, root dfID, dDirs map[dfID]map[string]dfID, dData map[dfID]dfBlob) (string, *dfRecorder) {
	sc.t.Helper()
	dir, err := os.MkdirTemp(sc.parent, ".checkpoint-df-")
	if err != nil {
		sc.t.Fatal(err)
	}
	inodes, err := sc.model.materialize(img, root, dir)
	if err != nil {
		os.RemoveAll(dir)
		sc.t.Fatal(err)
	}
	rec := newDFRecorderFrom(sc.t, sc.model, dir, inodes, dDirs, dData)
	return dir, rec
}
func dfRelease(dir string, rec *dfRecorder) {
	rec.close()
	os.RemoveAll(dir)
}
func (sc *dfScenario) freshBase() (string, *dfRecorder) {
	return sc.fresh(sc.base.last, sc.base.rootID, sc.base.dDirs, sc.base.dData)
}

// run executes the step under the recorder. With retry, it repeats the step on
// the same handle with injection disabled.
func (sc *dfScenario) run(dir string, rec *dfRecorder, retry bool) (err, retryErr error) {
	s, e := Open(dir, testOwner())
	if e != nil {
		sc.t.Fatal(e)
	}
	defer s.Close()
	undo := rec.install()
	defer undo()
	ctx := context.Background()
	fresh, err := dfStep(ctx, s, sc.in, sc.step)
	if fresh && err != nil {
		sc.t.Error("failed claim returned fresh launch authority", err)
	}
	rec.point("returned", err == nil)
	if retry {
		rec.fault = nil
		again, e := dfStep(ctx, s, sc.in, sc.step)
		retryErr = e
		if again && (retryErr != nil || fresh) {
			sc.t.Error("invalid retry launch authority", retryErr)
		}
		rec.point("retried", retryErr == nil)
	}
	return err, retryErr
}

type dfCrashSet struct {
	byKey map[string]dfCrash
	order []string
}

func (c *dfCrashSet) add(model *dfModel, rec *dfRecorder, prefix string, exhaustive bool) {
	if c.byKey == nil {
		c.byKey = map[string]dfCrash{}
	}
	for _, p := range rec.points {
		for _, x := range model.crashes(p, rec.rootID, exhaustive) {
			key := fmt.Sprintf("%s/%v", x.key, x.success)
			if _, ok := c.byKey[key]; !ok {
				x.desc = prefix + x.desc
				c.byKey[key] = x
				c.order = append(c.order, key)
			}
		}
	}
}

// checkAll materialises every crash state and asserts the recovery invariants.
// No durable hook may be installed while it runs.
func (sc *dfScenario) checkAll(set *dfCrashSet) {
	sc.t.Helper()
	if durableHook != nil {
		sc.t.Fatal("durable hook installed during checks")
	}
	// Each worker may republish a 128 MiB memory artifact on tmpfs.
	workers := runtime.GOMAXPROCS(0)
	if workers > 3 {
		workers = 3
	}
	work := make(chan dfCrash)
	var mu sync.Mutex
	var failures []string
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				if e := sc.check(c); e != nil {
					mu.Lock()
					failures = append(failures, c.desc+": "+e.Error())
					mu.Unlock()
				}
			}
		}()
	}
	for _, k := range set.order {
		work <- set.byKey[k]
	}
	close(work)
	wg.Wait()
	sort.Strings(failures)
	for i, f := range failures {
		if i == 12 {
			sc.t.Errorf("... and %d more", len(failures)-i)
			break
		}
		sc.t.Error(f)
	}
	sc.t.Logf("%s: %d distinct crash states checked, %d violations", sc.step, len(set.order), len(failures))
}

func (sc *dfScenario) check(c dfCrash) (err error) {
	dir, err := os.MkdirTemp(sc.parent, ".checkpoint-df-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if _, err = sc.model.materialize(c.img, c.root, dir); err != nil {
		return fmt.Errorf("materialise: %w", err)
	}
	s, err := Open(dir, testOwner())
	if err != nil {
		return fmt.Errorf("reopen: %w", err)
	}
	defer s.Close()
	return sc.checkReopened(s, dir, c.success)
}

func (sc *dfScenario) checkReopened(s *Store, dir string, success bool) error {
	ctx := context.Background()
	m := sc.in.m
	id, pin := m.CheckpointID, m.SHA256()
	sib, sibPin := sc.sibling.CheckpointID, sc.sibling.SHA256()
	// No generation mixing: the sibling is intact and each pin binds one directory.
	if got, e := s.Verify(ctx, sib, sibPin); e != nil || got != sc.sibling.Canonical() {
		return fmt.Errorf("sibling generation damaged: %v", e)
	}
	if !bytes.Equal(dfOwnership(dir, sc.sibling), sc.siblingOwner) {
		return errors.New("sibling ownership changed")
	}
	if _, e := s.Verify(ctx, sib, pin); e == nil {
		return errors.New("foreign pin verified the sibling")
	}
	if _, e := s.Verify(ctx, id, sibPin); e == nil {
		return errors.New("sibling pin verified this generation")
	}
	switch sc.step {
	case "publish":
		return sc.checkPublish(ctx, s, dir, success)
	case "collect", "retry-collect", "transition-collect", "terminal-collect":
		return sc.checkCollect(ctx, s, dir, success)
	default:
		return sc.checkOwner(ctx, s, dir, success)
	}
}

// Unlike the power-loss model this exercises actual process death, keeping
// the kernel page cache. Before rename only the prior owner may be visible.
// After rename the new owner must be visible even before the directory sync.
func TestCheckpointRetryOwnerProcessDeath(t *testing.T) {
	for _, step := range dfRetry[3 : len(dfRetry)-1] {
		t.Run(step, func(t *testing.T) {
			sc := newDFScenario(t, "retry", step)
			for _, boundary := range []string{"owner-temp-synced", "owner-renamed"} {
				t.Run(boundary, func(t *testing.T) {
					dir, rec := sc.freshBase()
					defer dfRelease(dir, rec)
					runFaultChild(t, faultChildSpec{Root: dir, Manifest: sc.in.m, Step: step, Boundary: boundary})
					want := sc.before
					if boundary == "owner-renamed" {
						want = sc.after
					}
					if !bytes.Equal(ownershipBytes(t, dir, sc.in.m), want) {
						t.Fatal("unexpected owner after process death")
					}
					s, err := Open(dir, testOwner())
					if err != nil {
						t.Fatal(err)
					}
					defer s.Close()
					if err = sc.checkReopened(s, dir, false); err != nil {
						t.Fatal(err)
					}
					if temps := faultTemps(t, dir); len(temps) > 0 {
						t.Fatal("orphan temporary after replay", temps)
					}
				})
			}
		})
	}
}

func (sc *dfScenario) checkPublish(ctx context.Context, s *Store, dir string, success bool) error {
	m := sc.in.m
	id, pin := m.CheckpointID, m.SHA256()
	got, e := s.Verify(ctx, id, pin)
	committed := e == nil
	if committed && got != m.Canonical() {
		return errors.New("published manifest mixed")
	}
	if success && !committed {
		return fmt.Errorf("Publish reported success but the publication is not durable: %v", e)
	}
	if dfOwnership(dir, m) != nil {
		return errors.New("publication gained ownership")
	}
	if committed {
		if found, e := s.ReadPublicationMetadata(ctx, id, pin); e != nil || !found {
			return fmt.Errorf("published checkpoint lost its provenance: %v", e)
		}
		// Replay converges without consuming sources.
		if r, e := s.Publish(ctx, m, Sources{}); e != nil || r != m.Canonical() {
			return fmt.Errorf("committed replay: %v", e)
		}
		return nil
	}
	r, e := s.Publish(ctx, m, faultSources())
	if e == nil {
		if r != m.Canonical() {
			return errors.New("republished manifest mixed")
		}
		if _, e = s.Verify(ctx, id, pin); e != nil {
			return fmt.Errorf("republished checkpoint does not verify: %v", e)
		}
		return nil
	}
	if !errors.Is(e, ErrRecoveryRequired) {
		return fmt.Errorf("unpublished replay neither converged nor required recovery: %v", e)
	}
	// An unpublished stage is never adopted, owned or collected.
	if _, e := s.RecordSourceExit(ctx, id, pin, sourceProof(m)); e == nil {
		return errors.New("unpublished checkpoint gained ownership")
	}
	if _, e := s.Collect(ctx, id, pin); e == nil {
		return errors.New("unpublished checkpoint collected")
	}
	return nil
}

func (sc *dfScenario) checkOwner(ctx context.Context, s *Store, dir string, success bool) error {
	m := sc.in.m
	id, pin := m.CheckpointID, m.SHA256()
	cur := dfOwnership(dir, m)
	committed, prior := bytes.Equal(cur, sc.after), bytes.Equal(cur, sc.before)
	if !committed && !prior {
		return fmt.Errorf("ownership record is neither the prior nor the next revision: %q", cur)
	}
	if success && !committed {
		return errors.New("step reported success but its record is not durable")
	}
	memory := filepath.Join(dir, id, MemoryFileName)
	if _, e := s.Verify(ctx, id, pin); e != nil || !dfExists(memory) {
		return fmt.Errorf("payload changed before collection: %v", e)
	}
	if !(sc.step == "retire" && committed) {
		if _, e := s.Collect(ctx, id, pin); e == nil || !dfExists(memory) {
			return fmt.Errorf("premature collection: %v", e)
		}
	}
	// The ordinary Collect path does not accept a v2 owner. Exercise the
	// disposal-aware collector too, even with the correct predecessor proof.
	if (sc.step == "unlaunched-retire" || strings.HasPrefix(sc.step, "retry-")) && !(sc.step == "retry-retire" && committed) {
		if _, e := s.CollectAfterResumeDisposals(ctx, id, pin, sc.in.refs); !errors.Is(e, ErrBusy) || !dfExists(memory) {
			return fmt.Errorf("premature retry collection: %v", e)
		}
	}
	if !(sc.step == "transition-retire" && committed) && strings.HasPrefix(sc.step, "transition-") {
		if _, e := s.CollectTransition(ctx, id, pin, sc.in.owner); e == nil || !dfExists(memory) {
			return fmt.Errorf("premature transition collection: %v", e)
		}
	}
	switch sc.step {
	case "claim", "retry-claim", "transition-claim":
		// A committed claim is lookup only; an uncommitted one was never
		// returned, so exactly one fresh launch authority exists overall.
		fresh, e := dfStep(ctx, s, sc.in, sc.step)
		if e != nil || fresh == committed {
			return fmt.Errorf("claim replay fresh=%v committed=%v: %v", fresh, committed, e)
		}
		if again, e := dfStep(ctx, s, sc.in, sc.step); e != nil || again {
			return fmt.Errorf("second launch authority: %v", e)
		}
		if sc.step != "transition-claim" {
			other := resumeIdentity(m)
			if sc.step == "retry-claim" {
				other = sc.in.retryIdentity()
			}
			other.OperationID = strings.Repeat("3", 32)
			if _, _, e := s.ClaimResume(ctx, id, pin, other, m.Compatibility); e == nil {
				return errors.New("second successor claimed")
			}
		} else {
			other := sc.in.r
			other.CommandSHA256 = strings.Repeat("e", 64)
			if _, _, e := s.ClaimTransitionResume(ctx, id, pin, sc.in.p, other, m.Compatibility); e == nil {
				return errors.New("second transition successor claimed")
			}
		}
	default:
		if _, e := dfStep(ctx, s, sc.in, sc.step); e != nil {
			return fmt.Errorf("replay did not converge: %v", e)
		}
	}
	if !bytes.Equal(dfOwnership(dir, m), sc.after) {
		return errors.New("replay converged to a different record")
	}
	switch sc.step {
	case "running", "retry-running":
		identity, other := resumeIdentity(m), faultRuntime(m)
		if sc.step == "retry-running" {
			identity, other = sc.in.retryIdentity(), sc.in.runtime
		}
		other.StartTicks++
		if _, e := s.RecordResumeRunning(ctx, id, pin, identity, other); e == nil {
			return errors.New("second runtime owner recorded")
		}
	case "transition-running":
		other := sc.in.runtime
		other.StartTicks++
		if _, e := s.RecordTransitionRunning(ctx, id, pin, sc.in.r, other); e == nil {
			return errors.New("second transition runtime recorded")
		}
	}
	if sc.step == "unlaunched-retire" || strings.HasPrefix(sc.step, "retry-") {
		if _, _, e := s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); e == nil {
			return errors.New("retired predecessor reclaimed the checkpoint")
		}
		if sc.step == "retry-running" {
			early := sc.in.exit
			early.ExitedAt = sc.in.unlaunched().RetiredAt.Add(-time.Nanosecond)
			if _, e := s.RecordResumeExit(ctx, id, pin, sc.in.retryIdentity(), early); !errors.Is(e, ErrConflict) {
				return fmt.Errorf("premature retry exit: %v", e)
			}
		}
		if !bytes.Equal(dfOwnership(dir, m), sc.after) {
			return errors.New("refused retry changed ownership")
		}
	}
	if sc.step != "retire" && !dfExists(memory) {
		return errors.New("memory collected during ownership replay")
	}
	return nil
}

// collect runs this scenario's collection step and returns its receipt time.
func (sc *dfScenario) collect(ctx context.Context, s *Store) (time.Time, error) {
	m := sc.in.m
	id, pin := m.CheckpointID, m.SHA256()
	switch sc.step {
	case "retry-collect":
		r, e := s.CollectAfterResumeDisposals(ctx, id, pin, sc.in.refs)
		if e == nil && (!r.Valid() || !sameResumeDisposals(r.ResumeDisposals, sc.in.refs)) {
			return time.Time{}, errors.New("invalid retry collection receipt")
		}
		return r.CollectedAt, e
	case "transition-collect":
		r, e := s.CollectTransition(ctx, id, pin, sc.in.owner)
		if e == nil && !r.Valid() {
			e = errors.New("invalid transition receipt")
		}
		return r.CollectedAt, e
	case "terminal-collect":
		r, e := s.CollectOrdinaryTerminal(ctx, id, pin, sc.in.terminal)
		if e == nil && !r.Valid() {
			e = errors.New("invalid terminal receipt")
		}
		return r.CollectedAt, e
	}
	r, e := s.Collect(ctx, id, pin)
	if e == nil && !r.Valid() {
		e = errors.New("invalid receipt")
	}
	return r.CollectedAt, e
}

func (sc *dfScenario) checkCollect(ctx context.Context, s *Store, dir string, success bool) error {
	m := sc.in.m
	id, pin := m.CheckpointID, m.SHA256()
	intentName, receiptName := ".collection-intent.json", ".collected.json"
	if sc.step == "terminal-collect" {
		intentName, receiptName = ".ordinary-collection-intent.json", ".ordinary-collected.json"
	}
	if !bytes.Equal(dfOwnership(dir, m), sc.before) {
		return errors.New("collection changed ownership")
	}
	intent := dfExists(filepath.Join(dir, id+intentName))
	payload := 0
	for _, name := range collectionNames {
		if dfExists(filepath.Join(dir, id, name)) {
			payload++
		}
	}
	if payload != len(collectionNames) && !intent {
		return fmt.Errorf("%d of %d payload files collected without a durable collection intent", len(collectionNames)-payload, len(collectionNames))
	}
	if success && (!dfExists(filepath.Join(dir, id+receiptName)) || dfExists(filepath.Join(dir, id))) {
		return errors.New("collection reported success but the receipt is not durable")
	}
	if sc.step == "terminal-collect" {
		// The resume stays claimed: a lookup is never fresh launch authority
		// and no second successor may claim the collecting checkpoint.
		if _, fresh, e := s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); e == nil && fresh {
			return errors.New("collecting checkpoint granted fresh launch authority")
		}
		other := resumeIdentity(m)
		other.OperationID = strings.Repeat("3", 32)
		if _, _, e := s.ClaimResume(ctx, id, pin, other, m.Compatibility); e == nil {
			return errors.New("collecting checkpoint claimed by a second successor")
		}
	} else if _, _, e := s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); e == nil {
		return errors.New("collecting checkpoint claimed")
	}
	if sc.step == "retry-collect" {
		if _, _, e := s.ClaimResume(ctx, id, pin, sc.in.retryIdentity(), m.Compatibility); e == nil {
			return errors.New("collecting retry claimed")
		}
		wrong := sc.in.refs[0]
		wrong.RetirementSHA256 = strings.Repeat("0", 64)
		if _, e := s.CollectAfterResumeDisposals(ctx, id, pin, []ResumeRetirementDisposalReference{wrong}); e == nil {
			return errors.New("collection accepted another predecessor")
		}
	}
	at, e := sc.collect(ctx, s)
	if e != nil {
		return fmt.Errorf("collection did not converge: %v", e)
	}
	again, e := sc.collect(ctx, s)
	if e != nil || !again.Equal(at) {
		return fmt.Errorf("receipt changed on replay: %v", e)
	}
	if dfExists(filepath.Join(dir, id)) {
		return errors.New("payload retained after receipt")
	}
	if !bytes.Equal(dfOwnership(dir, m), sc.before) {
		return errors.New("collection replay changed ownership")
	}
	return nil
}

type dfCase struct{ seq, step string }

func dfCases() []dfCase {
	var out []dfCase
	for _, step := range dfOrdinary {
		out = append(out, dfCase{"ordinary", step})
	}
	// Include the first unlaunched retirement once, before the same-host
	// and generation-transition paths diverge.
	for _, step := range dfRetry[3:] {
		out = append(out, dfCase{"retry", step})
	}
	for _, step := range dfTransition[4:] {
		out = append(out, dfCase{"transition", step})
	}
	out = append(out, dfCase{"terminal", "terminal-collect"})
	return out
}

// TestCheckpointPowerLossAtEveryDurableBoundary records each step, enumerates
// the power-loss states at every operation boundary, and also composes
// process death at every boundary with a restarted replay followed by power
// loss at any point of that replay (or after it reported success).
func TestCheckpointPowerLossAtEveryDurableBoundary(t *testing.T) {
	for _, c := range dfCases() {
		t.Run(c.seq+"/"+c.step, func(t *testing.T) {
			start := time.Now()
			sc := newDFScenario(t, c.seq, c.step)
			dir, rec := sc.freshBase()
			if err, _ := sc.run(dir, rec, false); err != nil {
				t.Fatal("uninjected step failed", err)
			}
			var set dfCrashSet
			set.add(sc.model, rec, "power loss: ", true)
			dfRelease(dir, rec)
			// Process death at each boundary leaves the volatile tree; the
			// restarted replay then runs under the same durable model.
			for i, p := range rec.points {
				dir2, rec2 := sc.fresh(p.v, rec.rootID, p.dDirs, p.dData)
				if err, _ := sc.run(dir2, rec2, false); err != nil && !errors.Is(err, ErrRecoveryRequired) {
					t.Errorf("replay after process death at %s: %v", p.label, err)
				}
				set.add(sc.model, rec2, fmt.Sprintf("death@%d %s; replay then power loss: ", i, p.label), false)
				dfRelease(dir2, rec2)
			}
			sc.checkAll(&set)
			t.Logf("%d boundaries, %s", len(rec.points), time.Since(start).Round(time.Millisecond))
		})
	}
}

type dfFault struct {
	index int
	kind  string
	label string
	after bool
	errno unix.Errno
}

func (f dfFault) String() string {
	when := "before"
	if f.after {
		when = "after"
	}
	return fmt.Sprintf("%s#%d %s %s %s", f.errno, f.index, f.kind, f.label, when)
}

// dfFaults lists the injections for a recorded operation sequence: EIO and
// ENOSPC before every write (first and second chunk of each file), file fsync,
// directory fsync and namespace change, plus EIO after each namespace change
// has already happened (an ambiguous commit).
func dfFaults(ops []durableOp) []dfFault {
	var out []dfFault
	writes := map[string]int{}
	for i, op := range ops {
		if op.Kind == "write" {
			writes[op.Label]++
			if writes[op.Label] > 2 {
				continue
			}
		}
		for _, errno := range []unix.Errno{unix.EIO, unix.ENOSPC} {
			out = append(out, dfFault{i, op.Kind, op.Label, false, errno})
		}
		switch op.Kind {
		case "rename", "link", "unlink", "mkdir", "rmdir":
			out = append(out, dfFault{i, op.Kind, op.Label, true, unix.EIO})
		}
	}
	return out
}

// TestCheckpointIOErrorInjectionAtEveryDurableBoundary injects EIO/ENOSPC at
// each write, file fsync, rename/link/unlink and directory fsync of every step.
// The step must report the failure; every power-loss state after the failure
// must recover to the exact prior or next generation (or fail closed); and a
// retry on the same handle may report success only once the result is durable.
func TestCheckpointIOErrorInjectionAtEveryDurableBoundary(t *testing.T) {
	for _, c := range dfCases() {
		t.Run(c.seq+"/"+c.step, func(t *testing.T) {
			start := time.Now()
			sc := newDFScenario(t, c.seq, c.step)
			dir, rec := sc.freshBase()
			if err, _ := sc.run(dir, rec, false); err != nil {
				t.Fatal("uninjected step failed", err)
			}
			faults := dfFaults(rec.ops)
			dfRelease(dir, rec)
			var set dfCrashSet
			refused := 0
			for _, f := range faults {
				dir, rec := sc.freshBase()
				hit := false
				rec.fault = func(i int, op durableOp, after bool) error {
					if i != f.index || after != f.after {
						return nil
					}
					if op.Kind != f.kind || op.Label != f.label {
						t.Errorf("%s: operation sequence diverged at %s %s", f, op.Kind, op.Label)
					}
					hit = true
					return f.errno
				}
				err, retryErr := sc.run(dir, rec, true)
				set.add(sc.model, rec, f.String()+": ", false)
				dfRelease(dir, rec)
				if !hit {
					t.Errorf("%s: injection point not reached", f)
					continue
				}
				if err == nil {
					t.Errorf("%s: injected failure was not reported", f)
				} else if !errors.Is(err, f.errno) {
					t.Logf("%s: reported as %v", f, err)
				}
				if retryErr != nil {
					refused++
					if !errors.Is(retryErr, ErrRecoveryRequired) {
						t.Errorf("%s: retry neither converged nor required recovery: %v", f, retryErr)
					}
				}
			}
			sc.checkAll(&set)
			t.Logf("%d injections (%d retries fail closed), %s", len(faults), refused, time.Since(start).Round(time.Millisecond))
		})
	}
}
