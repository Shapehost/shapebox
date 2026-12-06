//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// abortLiveBackend is the failed suspend's source session as the abort drives
// it: the real suspend backend of retainedSourceRunning with a fake
// Firecracker API (VM state, Resume, the running check) and a fake guest
// clock sync. The journal, the store, the jail outputs and the capture
// staging are real root files.
type abortLiveBackend struct {
	*suspendFaultBackend
	t            *testing.T
	jailfd       int
	jailDir      string
	captureDir   string
	owner        *suspendResidueOwner
	identity     checkpoint.RuntimeIdentity
	after        *checkpoint.RuntimeIdentity
	state        string
	resumes      int
	resumeErr    error
	resumeDelay  time.Duration
	ignoreResume bool
	// residueAtResume lists the residue that existed when Resume was sent.
	residueAtResume []string
	clocks          int
	clockErr        error
	stops           int
}

func (b *abortLiveBackend) observeSuspendResidueOwner(context.Context) (suspendResidueOwner, *checkpoint.RuntimeIdentity, int) {
	id := b.identity
	if b.owner != nil {
		return *b.owner, &id, b.jailfd
	}
	return suspendResidueOwner{Session: true, IdentityEqual: true, VMState: b.state}, &id, b.jailfd
}
func (b *abortLiveBackend) suspendAbortVMState(context.Context) (string, error) {
	return b.state, nil
}
func (b *abortLiveBackend) suspendAbortResume(context.Context) error {
	b.resumes++
	b.residueAtResume = b.residueNames()
	time.Sleep(b.resumeDelay)
	if !b.ignoreResume {
		b.state = "Running"
	}
	return b.resumeErr
}
func (b *abortLiveBackend) suspendAbortRunning(context.Context) (checkpoint.RuntimeIdentity, error) {
	if b.state != "Running" {
		return checkpoint.RuntimeIdentity{}, ErrRecoveryRequired
	}
	if b.after != nil {
		return *b.after, nil
	}
	return b.identity, nil
}
func (b *abortLiveBackend) suspendAbortClockSync(context.Context) error {
	b.clocks++
	return b.clockErr
}
func (b *abortLiveBackend) Stop() error {
	b.stops++
	return nil
}
func (b *abortLiveBackend) residueNames() []string {
	var out []string
	if entries, err := os.ReadDir(b.jailDir); err == nil {
		for _, e := range entries {
			if jailOutputName.MatchString(e.Name()) {
				out = append(out, "jail/"+e.Name())
			}
		}
	}
	if _, err := os.Lstat(b.captureDir); err == nil {
		out = append(out, "capture")
	}
	return out
}

type abortFixture struct {
	x *retainedSourceChain
	b *abortLiveBackend
	c SuspendAbortCommand
}

const abortOperationID = "55555555555555555555555555555555"

// newAbortFixture runs the real manager Suspend into a snapshot_create
// failure (W3″) and installs the source session the abort drives: VM state
// state ("Paused" for R1, "Running" for R0), the jail root (with the two
// snapshot outputs when outputs is set, owned by the runtime uid, plus a
// kernel image that is never residue) and, when capture is set, the capture
// staging: the four artifacts for R1, an empty directory for R0. It probes
// through the fleet (S2) and builds the abort command on the observation.
func newAbortFixture(t *testing.T, state string, outputs, capture bool) *abortFixture {
	t.Helper()
	x := retainedSourceRunning(t)
	ctx := context.Background()
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %w", context.DeadlineExceeded)
	fb := &suspendFaultBackend{exitedSourceBackend: x.b, captureErr: checkpointSuspendFailure("snapshot_create", cut)}
	x.m.session = fb
	if _, err := x.m.suspend(ctx, x.suspend, x.observe); CheckpointSuspendFailureCause(err).Stage != "snapshot_create" {
		t.Fatal("fixture suspend", err)
	}
	b := &abortLiveBackend{suspendFaultBackend: fb, t: t, jailfd: -1, state: state, identity: x.b.identity}
	root := filepath.Join(x.root, "jail-root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if outputs {
		for name, size := range map[string]int64{"memory.bin": 1 << 20, "state.bin": 14749} {
			writeOwned(t, filepath.Join(root, "checkpoint-"+x.suspend.CheckpointID+"-"+name), size, int(x.m.p.UID), int(x.m.p.GID))
		}
	}
	if err := os.WriteFile(filepath.Join(root, "vmlinux"), []byte("kernel"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	b.jailfd, b.jailDir = fd, root
	b.captureDir = filepath.Join(x.m.p.Workspace, "checkpoint-captures", x.suspend.CheckpointID)
	if capture {
		if err := os.MkdirAll(b.captureDir, 0700); err != nil {
			t.Fatal(err)
		}
		if state == "Paused" {
			for name, size := range map[string]int64{checkpoint.RootFileName: 4096, checkpoint.DataFileName: 4096, checkpoint.MemoryFileName: 1 << 20, checkpoint.StateFileName: 14749} {
				writeOwned(t, filepath.Join(b.captureDir, name), size, os.Geteuid(), os.Getegid())
			}
		}
	}
	x.m.session = b
	o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
	want := SuspendResiduePausedUnpublished
	if state == "Running" {
		want = SuspendResidueRunningUnpublished
	}
	if err != nil || o.Class != want {
		t.Fatalf("fixture probe: %+v %v", o, err)
	}
	c := SuspendAbortCommand{Version: 1, OperationID: abortOperationID, Observation: o, IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("fixture command")
	}
	return &abortFixture{x: x, b: b, c: c}
}

func writeOwned(t *testing.T, path string, size int64, uid, gid int) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, size), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
}

func (f *abortFixture) abortWithin(d time.Duration, hook func(string) error) (ExecutedReceipt[SuspendAbortResult], error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return f.x.f.abortSuspendReceipt(ctx, f.c, hook)
}

func (f *abortFixture) abort(hook func(string) error) (ExecutedReceipt[SuspendAbortResult], error) {
	return f.abortWithin(30*time.Second, hook)
}

func (f *abortFixture) journal(suffix string) string {
	return filepath.Join(f.x.m.p.Workspace, "persistent-checkpoints", f.x.suspend.Source.SuspendOperationID+suffix)
}

func (f *abortFixture) exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func (f *abortFixture) output(name string) string {
	return filepath.Join(f.b.jailDir, "checkpoint-"+f.x.suspend.CheckpointID+"-"+name)
}

// residueIntact reports that every observed RAM copy is still in place.
func (f *abortFixture) residueIntact(t *testing.T) bool {
	t.Helper()
	return f.exists(t, f.output("memory.bin")) && f.exists(t, f.output("state.bin")) && f.exists(t, filepath.Join(f.b.captureDir, checkpoint.MemoryFileName))
}

// CKP-105 follow-up S3 through real root records: an R1 abort (W3″: the
// paused source, two jail outputs and the capture staging) removes every RAM
// copy before it resumes the guest, keeps every other jail file, resumes
// once, syncs the clock, writes the receipt and admits guest requests again.
// The settled suspend holds nothing, a replay returns the same receipt, and
// only a new suspend of the same source (new operation, new checkpoint) is
// admitted.
func TestSuspendAbortR1ThroughRealRecords(t *testing.T) {
	f := newAbortFixture(t, "Paused", true, true)
	ctx := context.Background()
	if len(f.c.Observation.Residue) != 6 {
		t.Fatalf("observed residue %+v", f.c.Observation.Residue)
	}
	out, err := f.abort(nil)
	if err != nil || out.Replayed() || !out.Result.ValidFor(f.c) {
		t.Fatalf("%+v %v", out, err)
	}
	r := out.Result
	if r.Class != SuspendResiduePausedUnpublished || r.ResumeSentAt == nil || r.ClockSync != SuspendAbortClockSynced || f.b.resumes != 1 || f.b.clocks != 1 {
		t.Fatalf("receipt %+v resumes %d clocks %d", r, f.b.resumes, f.b.clocks)
	}
	if len(f.b.residueAtResume) != 0 {
		t.Fatalf("Resume sent while RAM copies remained: %v", f.b.residueAtResume)
	}
	if f.exists(t, f.output("memory.bin")) || f.exists(t, f.output("state.bin")) || f.exists(t, f.b.captureDir) {
		t.Fatal("residue left behind the receipt")
	}
	if !f.exists(t, filepath.Join(f.b.jailDir, "vmlinux")) || !f.exists(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-captures")) {
		t.Fatal("the abort removed something that was never residue")
	}
	if f.x.m.active.State != "running" || f.x.m.suspendFailure != nil {
		t.Fatal("guest requests still fenced", f.x.m.active.State)
	}
	if !f.exists(t, f.journal(suspendAbortIntentSuffix)) || !f.exists(t, f.journal(suspendAbortReceiptSuffix)) || !f.exists(t, f.journal(suspendIntentSuffix)) {
		t.Fatal("settled triple")
	}
	raw, err := os.ReadFile(f.journal(suspendAbortReceiptSuffix))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := json.Marshal(r); string(raw) != string(want) {
		t.Fatal("receipt bytes")
	}
	g, err := readCheckpointAccountingProjection(ctx, f.x.m.p)
	if err != nil || g.active || g.present || g.diskMiB != 0 || len(g.suspends) != 0 || len(g.settledSuspends) != 1 {
		t.Fatalf("projection after the abort: active %v present %v disk %d suspends %d settled %d: %v", g.active, g.present, g.diskMiB, len(g.suspends), len(g.settledSuspends), err)
	}
	if err = checkpointLifecycleFence(f.x.m.p.Workspace); err != nil {
		t.Fatal("settled owner still fenced", err)
	}
	// Replay and lookup answer the same receipt; nothing runs again.
	again, err := f.abort(nil)
	if err != nil || !again.Replayed() || again.Result.CommandSHA256 != r.CommandSHA256 || !again.Result.CompletedAt.Equal(r.CompletedAt) || f.b.resumes != 1 {
		t.Fatalf("replay %+v %v", again, err)
	}
	found, ok, intent, err := f.x.f.LookupSuspendAbort(ctx, f.c)
	if err != nil || !ok || !intent || !found.ValidFor(f.c) {
		t.Fatal("lookup", ok, intent, err)
	}
	other := f.c
	other.OperationID = strings.Repeat("6", 32)
	if _, err = f.x.f.abortSuspendReceipt(ctx, other, nil); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("another abort of the settled suspend", err)
	}
	// A settled suspend is not observed again.
	if o, err := f.x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(f.x)); err == nil {
		t.Fatalf("settled suspend observed: %+v", o)
	}
	// The aborted operation and checkpoint never publish.
	f.b.captureErr = nil
	if _, err = f.x.m.suspend(ctx, f.x.suspend, f.x.observe); !errors.Is(err, ErrSuspendAborted) {
		t.Fatal("aborted suspend replayed", err)
	}
	reuse := f.x.suspend
	reuse.Source.SuspendOperationID = strings.Repeat("9", 32)
	reuse.IssuedAt = time.Now().UTC()
	if _, err = f.x.m.suspend(ctx, reuse, f.x.observe); !errors.Is(err, ErrSuspendAborted) {
		t.Fatal("aborted checkpoint reused", err)
	}
	// rv982: the aborted operation with a new checkpoint is refused too.
	sameOperation := f.x.suspend
	sameOperation.CheckpointID = strings.Repeat("e", 32)
	sameOperation.IssuedAt = time.Now().UTC()
	if !sameOperation.Valid() {
		t.Fatal("same operation fixture")
	}
	if _, err = f.x.m.suspend(ctx, sameOperation, f.x.observe); !errors.Is(err, ErrSuspendAborted) {
		t.Fatal("aborted operation reused", err)
	}
	if f.b.captures != 1 {
		t.Fatal("a refused suspend captured")
	}
	// The tenant's new suspend of the same running source is admitted.
	next := reuse
	next.CheckpointID = strings.Repeat("e", 32)
	if !next.Valid() {
		t.Fatal("next suspend fixture")
	}
	done, err := f.x.m.suspend(ctx, next, f.x.observe)
	if err != nil || !done.ValidFor(next) || f.x.m.active.State != "suspended" {
		t.Fatal("second suspend after the abort", err)
	}
	g, err = readCheckpointAccountingProjection(ctx, f.x.m.p)
	if err != nil || g.active || !g.present || len(g.suspended) != 1 || len(g.settledSuspends) != 1 {
		t.Fatal("projection after the second suspend", err)
	}
}

// An R0 abort (the Pause never took effect): nothing to resume, no clock
// jump, the empty capture directory goes.
func TestSuspendAbortR0ThroughRealRecords(t *testing.T) {
	f := newAbortFixture(t, "Running", false, true)
	out, err := f.abort(nil)
	if err != nil || !out.Result.ValidFor(f.c) {
		t.Fatal(err)
	}
	r := out.Result
	if r.Class != SuspendResidueRunningUnpublished || r.ResumeSentAt != nil || r.ClockSync != SuspendAbortClockNotNeeded || len(r.Removed) != 0 || f.b.resumes != 0 || f.b.clocks != 0 {
		t.Fatalf("%+v resumes %d clocks %d", r, f.b.resumes, f.b.clocks)
	}
	if f.exists(t, f.b.captureDir) || f.x.m.active.State != "running" {
		t.Fatal("R0 abort left the capture directory or the fence")
	}
}

// Each refusal of §4.3 before the receipt, through real records.
func TestSuspendAbortRefusesWhatItCannotProve(t *testing.T) {
	memory := func(f *abortFixture) string { return f.output("memory.bin") }
	for _, tc := range []struct {
		name string
		// prepare runs after the probe, before the abort.
		prepare func(*testing.T, *abortFixture)
		// hook runs inside the abort.
		hook   func(*testing.T, *abortFixture, string) error
		want   error
		intent bool // the abort intent is durable afterwards
		intact bool // every observed RAM copy is still in place
	}{
		{name: "residue changed", prepare: func(t *testing.T, f *abortFixture) {
			if err := os.Remove(f.output("state.bin")); err != nil {
				t.Fatal(err)
			}
		}, want: ErrSuspendAbortObservationStale},
		{name: "guest running with residue", prepare: func(t *testing.T, f *abortFixture) { f.b.state = "Running" }, want: ErrSuspendAbortObservationStale, intact: true},
		{name: "runtime changed", prepare: func(t *testing.T, f *abortFixture) { f.b.identity.PID++ }, want: ErrSuspendAbortObservationStale, intact: true},
		{name: "foreign capture file", prepare: func(t *testing.T, f *abortFixture) {
			writeOwned(t, filepath.Join(f.b.captureDir, "extra"), 1, os.Geteuid(), os.Getegid())
		}, want: ErrSuspendAbortObservationStale, intact: true},
		{name: "owner exited", prepare: func(t *testing.T, f *abortFixture) {
			f.b.owner = &suspendResidueOwner{Session: true, PIDFDReadable: true}
		}, want: ErrSuspendAbortOwnerLost, intact: true},
		{name: "no session", prepare: func(t *testing.T, f *abortFixture) { f.x.m.session = nil }, want: ErrSuspendAbortOwnerLost, intact: true},
		{name: "inspect unanswered", prepare: func(t *testing.T, f *abortFixture) {
			f.b.owner = &suspendResidueOwner{Session: true, IdentityEqual: true}
		}, want: ErrSuspendRecoveryUndecided, intact: true},
		{name: "publication traced before the abort", prepare: func(t *testing.T, f *abortFixture) {
			writeOwned(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-artifacts", f.x.suspend.CheckpointID+".provenance.json"), 1, os.Geteuid(), os.Getegid())
		}, want: ErrSuspendAbortPublicationTraced, intact: true},
		{name: "publication traced after the removal", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "residue_removed" {
				writeOwned(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-artifacts", f.x.suspend.CheckpointID+".provenance.json"), 1, os.Geteuid(), os.Getegid())
			}
			return nil
		}, want: ErrSuspendAbortPublicationTraced, intent: true},
		{name: "inode swapped", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "classified" {
				// A new inode under the same name (created before the old
				// one is freed, so its number differs).
				swap := filepath.Join(f.b.jailDir, "swap")
				writeOwned(t, swap, 1<<20, int(f.x.m.p.UID), int(f.x.m.p.GID))
				if err := os.Rename(swap, memory(f)); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true},
		{name: "hard link", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "classified" {
				if err := os.Link(memory(f), filepath.Join(f.b.jailDir, "second-name")); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true, intact: true},
		{name: "symlink", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "classified" {
				if err := os.Remove(memory(f)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("vmlinux", memory(f)); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true},
		{name: "missing object without an earlier intent", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "classified" {
				if err := os.Remove(f.output("state.bin")); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrSuspendAbortObservationStale, intent: true},
		{name: "foreign capture file before the rmdir", hook: func(t *testing.T, f *abortFixture, at string) error {
			if at == "classified" {
				writeOwned(t, filepath.Join(f.b.captureDir, "extra"), 1, os.Geteuid(), os.Getegid())
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAbortFixture(t, "Paused", true, true)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			var hook func(string) error
			if tc.hook != nil {
				hook = func(at string) error { return tc.hook(t, f, at) }
			}
			out, err := f.abort(hook)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%+v %v (want %v)", out, err, tc.want)
			}
			if f.b.resumes != 0 || f.exists(t, f.journal(suspendAbortReceiptSuffix)) || f.x.m.active.State != "suspending" {
				t.Fatal("a refused abort resumed, settled or unfenced", f.b.resumes, f.x.m.active.State)
			}
			if f.exists(t, f.journal(suspendAbortIntentSuffix)) != tc.intent {
				t.Fatal("abort intent", !tc.intent)
			}
			if tc.intact && !f.residueIntact(t) {
				t.Fatal("a refused abort removed residue")
			}
			if tc.name == "foreign capture file before the rmdir" && !f.exists(t, filepath.Join(f.b.captureDir, "extra")) {
				t.Fatal("a file that was never residue was removed")
			}
			if !tc.intent {
				// Nothing changed: the retry still refuses on the retained intent.
				if _, err = f.x.m.suspend(context.Background(), f.x.suspend, f.x.observe); !errors.Is(err, ErrSuspendIntentRetained) {
					t.Fatal("retry after a refused abort", err)
				}
			}
		})
	}
}

// §4.5, row by row, with the real journal.
// rv982 review: the Resume follows the re-classified class, not the VM state
// alone. A guest whose state no longer matches its class at the Resume step
// is refused without a Resume or a receipt, and a residue object whose owner
// changed under the same inode is not removed.
func TestSuspendAbortRefusesStateAndOwnerDrift(t *testing.T) {
	for _, tc := range []struct {
		name, state, flip string
		outputs           bool
	}{{"R0 guest paused before the resume", "Running", "Paused", false}, {"R1 guest running before the resume", "Paused", "Running", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAbortFixture(t, tc.state, tc.outputs, true)
			_, err := f.abort(func(at string) error {
				if at == "residue_removed" {
					f.b.state = tc.flip
				}
				return nil
			})
			if !errors.Is(err, ErrSuspendAbortObservationStale) || f.b.resumes != 0 || f.exists(t, f.journal(suspendAbortReceiptSuffix)) || f.x.m.active.State != "suspending" {
				t.Fatal("state drift", err, f.b.resumes, f.x.m.active.State)
			}
		})
	}
	t.Run("jail output owner changed", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("chown needs root")
		}
		f := newAbortFixture(t, "Paused", true, true)
		memory := f.output("memory.bin")
		_, err := f.abort(func(at string) error {
			if at == "classified" {
				if err := os.Chown(memory, int(f.x.m.p.UID)+1, int(f.x.m.p.GID)); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		})
		if !errors.Is(err, ErrRecoveryRequired) || !f.exists(t, memory) || f.b.resumes != 0 || f.exists(t, f.journal(suspendAbortReceiptSuffix)) {
			t.Fatal("owner drift", err, f.b.resumes)
		}
	})
}

func TestSuspendAbortCrashMatrix(t *testing.T) {
	ctx := context.Background()
	stop := errors.New("crash")
	t.Run("before the intent", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		if _, err := f.abort(func(at string) error {
			if at == "classified" {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if f.exists(t, f.journal(suspendAbortIntentSuffix)) || !f.residueIntact(t) {
			t.Fatal("state changed before the intent")
		}
		if out, err := f.abort(nil); err != nil || out.Replayed() || f.b.resumes != 1 {
			t.Fatal("abort after a pre-intent stop", err)
		}
	})
	t.Run("helper crash after the intent", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		if _, err := f.abort(func(at string) error {
			if at == "intent_written" {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		// The VMM dies with the helper (§1.4): a restarted helper holds no
		// session. The probe says R4, the lookup intent_without_result, and
		// the abort refuses: the RAM is gone.
		f.x.m.lock.Close()
		f.x.m.lock = nil
		restarted := &PersistentFleet{ctx: ctx, p: f.x.f.p, dir: f.x.f.dir, limits: f.x.f.limits, managers: map[string]*PersistentManager{}}
		o, err := restarted.ProbeSuspendRecovery(ctx, suspendProbeOf(f.x))
		if err != nil || o.Class != SuspendResidueOwnerLost {
			t.Fatalf("%+v %v", o, err)
		}
		if _, found, intent, err := restarted.LookupSuspendAbort(ctx, f.c); err != nil || found || !intent {
			t.Fatal("lookup after the crash", found, intent, err)
		}
		if _, err = restarted.AbortSuspendReceipt(ctx, f.c); !errors.Is(err, ErrSuspendAbortOwnerLost) {
			t.Fatal("abort of a lost owner", err)
		}
		if len(restarted.managers) != 0 {
			t.Fatal("a manager was created")
		}
	})
	t.Run("node crash during the removal", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		first := "removed:jail/checkpoint-" + f.x.suspend.CheckpointID + "-memory.bin"
		if _, err := f.abort(func(at string) error {
			if at == first {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if f.exists(t, f.output("memory.bin")) || !f.exists(t, f.output("state.bin")) || f.b.resumes != 0 {
			t.Fatal("partial removal fixture")
		}
		// The replay under a fresh grant re-classifies a subset and finishes.
		out, err := f.abort(nil)
		if err != nil || out.Replayed() || !out.Result.ValidFor(f.c) || len(out.Result.Removed) != 6 || f.b.resumes != 1 || len(f.b.residueAtResume) != 0 {
			t.Fatalf("replay after a partial removal: %+v %v", out, err)
		}
	})
	t.Run("resume response lost, guest running", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		f.b.resumeErr = errors.New("firecracker PATCH /vm: client cut")
		out, err := f.abort(nil)
		if err != nil || out.Result.ResumeSentAt == nil || f.b.resumes != 1 {
			t.Fatal(err)
		}
	})
	t.Run("resume response lost, guest still paused", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		f.b.ignoreResume, f.b.resumeErr = true, errors.New("cut")
		if _, err := f.abort(nil); err == nil || f.exists(t, f.journal(suspendAbortReceiptSuffix)) || f.x.m.active.State != "suspending" {
			t.Fatal("receipt for a guest still paused", err)
		}
		f.b.ignoreResume, f.b.resumeErr = false, nil
		out, err := f.abort(nil)
		if err != nil || out.Result.Class != SuspendResiduePausedUnpublished || f.b.resumes != 2 {
			t.Fatal("the next grant did not resume again", err, f.b.resumes)
		}
	})
	t.Run("resumed, crash before the receipt", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		if _, err := f.abort(func(at string) error {
			if at == "before_receipt" {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		// Running now; the observation said R1. The replay sends no Resume
		// and still syncs the clock.
		out, err := f.abort(nil)
		if err != nil || out.Result.Class != SuspendResidueRunningUnpublished || out.Result.ResumeSentAt != nil || out.Result.ClockSync != SuspendAbortClockSynced || f.b.resumes != 1 || f.b.clocks != 2 {
			t.Fatalf("%+v %v", out.Result, err)
		}
	})
	t.Run("clock sync fails", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		f.b.clockErr = errors.New("guest agent")
		out, err := f.abort(nil)
		if err != nil || out.Result.ClockSync != SuspendAbortClockFailed || f.x.m.active.State != "running" {
			t.Fatal(err)
		}
	})
	t.Run("identity changed after the resume", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		other := f.b.identity
		other.StartTicks++
		f.b.after = &other
		if _, err := f.abort(nil); !errors.Is(err, ErrRecoveryRequired) || f.exists(t, f.journal(suspendAbortReceiptSuffix)) {
			t.Fatal(err)
		}
	})
	t.Run("grant expired before the resume", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		if _, err := f.abortWithin(time.Second, func(at string) error {
			if at == "before_resume" {
				time.Sleep(1200 * time.Millisecond)
			}
			return nil
		}); err == nil || f.b.resumes != 0 {
			t.Fatal("resume after the grant", err, f.b.resumes)
		}
	})
	t.Run("grant expires after the resume is sent", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		f.b.resumeDelay = 1500 * time.Millisecond
		deadline := time.Now().Add(time.Second)
		out, err := f.abortWithin(time.Until(deadline), nil)
		if err != nil || out.Result.ResumeSentAt == nil || !out.Result.ResumeSentAt.Before(deadline) || !out.Result.CompletedAt.After(deadline) {
			t.Fatalf("%+v %v", out.Result, err)
		}
	})
	t.Run("expired before the manager", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if _, err := f.x.f.abortSuspendReceipt(ctx, f.c, nil); err == nil || f.exists(t, f.journal(suspendAbortIntentSuffix)) {
			t.Fatal("expired abort wrote its intent", err)
		}
	})
	t.Run("another command of the same suspend", func(t *testing.T) {
		f := newAbortFixture(t, "Paused", true, true)
		if _, err := f.abort(func(at string) error {
			if at == "intent_written" {
				return stop
			}
			return nil
		}); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		other := f.c
		other.OperationID = strings.Repeat("6", 32)
		if _, err := f.x.f.abortSuspendReceipt(ctx, other, nil); !errors.Is(err, ErrProfileConflict) {
			t.Fatal(err)
		}
		// Until the receipt, the same source cannot suspend again.
		f.b.captureErr = nil
		next := f.x.suspend
		next.Source.SuspendOperationID, next.CheckpointID, next.IssuedAt = strings.Repeat("9", 32), strings.Repeat("e", 32), time.Now().UTC()
		if _, err := f.x.m.suspend(ctx, next, f.x.observe); !errors.Is(err, ErrSuspendIntentRetained) {
			t.Fatal("suspend before the receipt", err)
		}
	})
}

// Helper shutdown of a live source after a settled abort stops it as an
// ordinary owner (cold terminal record); before the receipt it is still an
// uncertain suspend: recovery required, the child fenced.
func TestSuspendAbortLiveOwnerShutdown(t *testing.T) {
	for _, settled := range []bool{true, false} {
		t.Run(fmt.Sprint("settled=", settled), func(t *testing.T) {
			f := newAbortFixture(t, "Paused", true, true)
			var hook func(string) error
			if !settled {
				hook = func(at string) error {
					if at == "residue_removed" {
						return errors.New("crash")
					}
					return nil
				}
			}
			if _, err := f.abort(hook); (err == nil) != settled {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(f.x.m.p.Workspace, "persistent"), 0700); err != nil {
				t.Fatal(err)
			}
			f.x.m.mu.Lock()
			handled, err := f.x.m.stopCheckpointLocked()
			if !handled {
				err = f.x.m.stopLocked()
			}
			f.x.m.mu.Unlock()
			stopped := f.exists(t, filepath.Join(f.x.m.p.Workspace, "persistent", f.x.suspend.Source.StartOperationID+".stopped.json"))
			if settled && (handled || err != nil || !stopped || f.b.stops != 1) {
				t.Fatal("settled owner shutdown", handled, err, stopped, f.b.stops)
			}
			if !settled && (!handled || !errors.Is(err, ErrRecoveryRequired) || stopped || f.b.stops != 1) {
				t.Fatal("unsettled owner shutdown", handled, err, stopped, f.b.stops)
			}
		})
	}
}

// writeSuspendAbortRecords writes, as an abort does, the records of a suspend
// of start in profile p that failed after its intent (operation suspendOp,
// checkpoint checkpointID): the intent, the abort intent of an R1 observation
// and, when settled, the abort receipt. The projection validates them.
func writeSuspendAbortRecords(t *testing.T, p Profile, start, startHash, suspendOp, checkpointID string, settled bool) SuspendAbortCommand {
	t.Helper()
	s, _, _ := checkpointCommandFixture()
	s.CheckpointID = checkpointID
	s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Source.SuspendOperationID, s.Source.DiskOwnerOperationID = start, startHash, suspendOp, start
	s.Source.ProfileSHA256 = profileHash(p)
	s.Resources = p.RuntimeShape()
	s.Source.RuntimeProfileSHA256 = s.Resources.SHA256()
	now := time.Now().UTC()
	q := SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(SuspendRecoveryProbeWindow)}
	identity := checkpointRuntimeFixture(start, startHash, s.Compatibility.HostBootID)
	residue := []SuspendResidueObject{{Name: "jail/checkpoint-" + s.CheckpointID + "-memory.bin", Device: 1, Inode: 10, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + s.CheckpointID + "-state.bin", Device: 1, Inode: 11, Bytes: 14749}}
	o := SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: SuspendResiduePausedUnpublished, Runtime: &identity, VMState: "Paused", Residue: residue, ObservedAt: now}
	c := SuspendAbortCommand{Version: 1, OperationID: abortOperationID, Observation: o, IssuedAt: now}
	r := SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: SuspendResiduePausedUnpublished, Runtime: identity, Removed: residue, ResumeSentAt: &now, ClockSync: SuspendAbortClockSynced, CompletedAt: now}
	if !s.Valid() || !c.Valid() || !r.ValidFor(c) {
		t.Fatal("settled abort fixture")
	}
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	records := map[string]any{suspendOp + suspendIntentSuffix: s, suspendOp + suspendAbortIntentSuffix: c}
	if settled {
		records[suspendOp+suspendAbortReceiptSuffix] = r
	}
	for name, v := range records {
		if err := writeExclusive(dir, name, v); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// A cold owner whose only checkpoint records are a settled abort answers
// every lifecycle entry point exactly as with no checkpoint journal (§4.4:
// the shared settled predicate in the fence); an unsettled abort (no
// receipt) keeps every one fenced.
func TestSuspendAbortSettledOwnerLifecycle(t *testing.T) {
	type outcome struct {
		state string
		err   string
	}
	entries := map[string]func(*testing.T, *PersistentManager) outcome{
		"inspect": func(t *testing.T, m *PersistentManager) outcome {
			s, e := m.Inspect(context.Background(), testID)
			return outcome{s.State, fmt.Sprint(e)}
		},
		"stop": func(t *testing.T, m *PersistentManager) outcome {
			s, e := m.Stop(context.Background(), testID)
			return outcome{s.State, fmt.Sprint(e)}
		},
		"stop authorized": func(t *testing.T, m *PersistentManager) outcome {
			s, e := m.StopAuthorized(context.Background(), testID, strings.Repeat("a", 64), strings.Repeat("9", 32))
			return outcome{s.State, fmt.Sprint(e)}
		},
		"delete": func(t *testing.T, m *PersistentManager) outcome {
			r, e := m.Delete(context.Background(), testID, strings.Repeat("a", 64), strings.Repeat("9", 32))
			return outcome{fmt.Sprint(r.Valid()), fmt.Sprint(e)}
		},
	}
	for name, entry := range entries {
		t.Run(name, func(t *testing.T) {
			run := func(records string) outcome {
				m := persistentFixture(t)
				historyFixture(t, m, true)
				switch records {
				case "settled":
					writeSuspendAbortRecords(t, m.p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
				case "unsettled":
					writeSuspendAbortRecords(t, m.p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), false)
				}
				return entry(t, m)
			}
			base, settled, unsettled := run("none"), run("settled"), run("unsettled")
			if settled != base {
				t.Fatalf("settled %+v, no journal %+v", settled, base)
			}
			if unsettled == base || unsettled.err == "<nil>" {
				t.Fatalf("unsettled abort not fenced: %+v", unsettled)
			}
		})
	}
	t.Run("restart replay", func(t *testing.T) {
		run := func(records string) outcome {
			m, r := restartFixture(t)
			if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e != nil {
				t.Fatal(e)
			}
			fakeStoppedRestart(t, m, r)
			if records != "none" {
				writeSuspendAbortRecords(t, m.p, r.Spec.OperationID, r.Spec.CommandSHA256, strings.Repeat("d", 32), strings.Repeat("c", 32), records == "settled")
			}
			s, e := m.Restart(context.Background(), r.Spec)
			return outcome{s.State, fmt.Sprint(e)}
		}
		base, settled, unsettled := run("none"), run("settled"), run("unsettled")
		if base.state != "stopped" || settled != base || !strings.Contains(unsettled.err, ErrRecoveryRequired.Error()) {
			t.Fatalf("base %+v settled %+v unsettled %+v", base, settled, unsettled)
		}
	})
}

// A resumed owner (its source was itself a checkpoint resume) keeps the
// checkpoint stop path and the shutdown classification when a later suspend
// of it was aborted: the projection reads the settled records; before the
// receipt the shutdown still reports recovery.
func TestSuspendAbortSettledResumedOwner(t *testing.T) {
	for _, settled := range []bool{true, false} {
		t.Run(fmt.Sprint("settled=", settled), func(t *testing.T) {
			p, s, c, put := checkpointProjectionFixture(t)
			status := observationFixture()
			status.RuntimeProfile = &c.Manifest.Resources
			status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
			status.OperationID = c.Identity.OperationID
			status.CommandSHA256 = c.SHA256()
			status.ProfileSHA256 = c.ProfileSHA256
			status.StartedAt = c.IssuedAt.Add(time.Second)
			runtime := checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
			resumed := ResumeResult{Version: 1, Command: c, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
			exited := resumed.CompletedAt.Add(time.Second)
			proof := checkpoint.ExitProof{Runtime: runtime, ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: exited}
			identity := c.ResumeIdentity()
			put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 4, Phase: "resume_exited", SourceExit: &s.SourceExit, Resume: &identity, Runtime: &runtime, ResumeExit: &proof})
			stopID := strings.Repeat("9", 32)
			status.State = "stopped"
			status.StoppedAt = &exited
			status.Evidence.CleanupVerified = true
			status.Shutdown = &ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: status.OperationID, StartCommandSHA256: status.CommandSHA256, GuestBootID: status.GuestBootID, ProcessExited: true, Outcome: "unconfirmed_exit"}
			dir := filepath.Join(p.Workspace, "persistent-checkpoints")
			for name, value := range map[string]any{c.Identity.OperationID + ".resume-intent.json": c, c.Identity.OperationID + ".resumed.json": resumed, c.Identity.OperationID + ".resume-exited.json": proof, c.Identity.OperationID + ".checkpoint-stop-intent.json": checkpointStopIntent{Version: 1, StopOperationID: stopID, Runtime: runtime}, c.Identity.OperationID + ".checkpoint-stopped.json": status} {
				if e := writeExclusive(dir, name, value); e != nil {
					t.Fatal(e)
				}
			}
			// The aborted suspend of the resumed runtime: a new operation and
			// checkpoint, bound to the same profile and shape.
			writeSuspendAbortRecords(t, p, c.Identity.OperationID, c.SHA256(), strings.Repeat("8", 32), strings.Repeat("4", 32), settled)
			m := &PersistentManager{ctx: context.Background(), p: p}
			if checkpointLifecycleFence(p.Workspace) == nil {
				t.Fatal("a resumed owner passed the settled predicate")
			}
			got, e := m.StopAuthorized(context.Background(), status.OperationID, status.CommandSHA256, stopID)
			if e != nil || got.State != "stopped" {
				t.Fatal("checkpoint stop replay beside the abort", e)
			}
			m.mu.Lock()
			handled, e := m.stopCheckpointLocked()
			m.mu.Unlock()
			if !handled || (e == nil) != settled {
				t.Fatal("shutdown classification", handled, e)
			}
		})
	}
}

// The one settled predicate (§4.4), through the lifecycle fence and the
// projection: only complete, bound triples are settled.
func TestSettledSuspendJournalFenceAndProjection(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, Profile, string)
		fenced  bool
		present bool
	}{
		{name: "settled", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
		}},
		{name: "two settled", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("8", 32), strings.Repeat("4", 32), true)
		}},
		{name: "unsettled", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), false)
		}, fenced: true, present: true},
		{name: "settled beside an unknown record", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
			if err := os.WriteFile(filepath.Join(dir, strings.Repeat("9", 32)+".unknown.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}, fenced: true, present: true},
		{name: "receipt not bound to its abort", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
			path := filepath.Join(dir, strings.Repeat("d", 32)+suspendAbortReceiptSuffix)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// The receipt's own class (the last "class" key) claims R0 beside a
			// Resume it sent: no abort writes that.
			i := strings.LastIndex(string(raw), `"class":"paused_unpublished"`)
			if i < 0 {
				t.Fatal("receipt class")
			}
			raw = []byte(string(raw[:i]) + `"class":"running_unpublished"` + string(raw[i+len(`"class":"paused_unpublished"`):]))
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}, fenced: true, present: true},
		{name: "abort without its suspend intent", prepare: func(t *testing.T, p Profile, dir string) {
			writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
			if err := os.Remove(filepath.Join(dir, strings.Repeat("d", 32)+suspendIntentSuffix)); err != nil {
				t.Fatal(err)
			}
		}, fenced: true, present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := fixture(t)
			dir := filepath.Join(p.Workspace, "persistent-checkpoints")
			tc.prepare(t, p, dir)
			if err := checkpointLifecycleFence(p.Workspace); (err != nil) != tc.fenced {
				t.Fatal("fence", err)
			}
			g, err := readCheckpointAccountingProjection(ctx, p)
			if tc.fenced && tc.name != "unsettled" {
				// Unbound or foreign records refuse the whole projection.
				if err == nil {
					t.Fatal("projection accepted", tc.name)
				}
				return
			}
			if err != nil || g.present != tc.present || g.active != tc.present {
				t.Fatalf("present %v active %v: %v", g.present, g.active, err)
			}
		})
	}
}

// Downgrade: the new names match no record an older projection or the
// REV_S3 reboot inventory knows (they end "-abort-intent.json" and
// "-aborted.json", not ".abort-intent.json" or ".suspend-intent.json"), so
// both refuse the journal as unknown; and the records do not decode as the
// resume abort's either.
func TestSuspendAbortRecordsRefusedByOlderDecoders(t *testing.T) {
	p, _ := fixture(t)
	c := writeSuspendAbortRecords(t, p, testID, strings.Repeat("a", 64), strings.Repeat("d", 32), strings.Repeat("c", 32), true)
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	id := c.Suspend().Source.SuspendOperationID
	for _, name := range []string{id + suspendAbortIntentSuffix, id + suspendAbortReceiptSuffix} {
		for _, known := range []string{".abort-intent.json", ".aborted.json", ".suspend-intent.json", ".suspended.json", ".resume-intent.json", ".resumed.json"} {
			if strings.HasSuffix(name, known) {
				t.Fatal(name, "ends like", known)
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, id+suspendAbortIntentSuffix))
	if err != nil {
		t.Fatal(err)
	}
	var old CheckpointAbortCommand
	if decode(raw, &old) == nil && old.Valid() {
		t.Fatal("an older projection would accept the abort intent as a resume abort")
	}
	raw, err = os.ReadFile(filepath.Join(dir, id+suspendAbortReceiptSuffix))
	if err != nil {
		t.Fatal(err)
	}
	var oldResult CheckpointAbortResult
	if decode(raw, &oldResult) == nil && oldResult.ValidFor(oldResult.Command) {
		t.Fatal("an older projection would accept the abort receipt")
	}
}
