//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

const disposalOperationID = "66666666666666666666666666666666"

// r4Fixture is the failed suspend of retainedSourceRunning after a helper
// restart (R4, the W3″ case once the helper went away): the real manager
// Suspend failed at snapshot_create, the source's jail is at its real path
// with the two snapshot outputs (owned by the runtime uid) beside a kernel
// image that is never residue, the capture staging holds the four artifacts,
// and the source's prepared ownership record pins the jail. Then the helper
// "restarts": the manager loses its session and lock and the fleet holds no
// manager for the owner. The fleet probe (S2) observes R4 and names all six
// objects; the disposal command binds that observation.
type r4Fixture struct {
	x       *retainedSourceChain
	jail    string
	capture string
	o       SuspendRecoveryObservation
	c       SuspendResidueDisposalCommand
}

func newR4Fixture(t *testing.T) *r4Fixture {
	t.Helper()
	x := retainedSourceRunning(t)
	ctx := context.Background()
	cut := fmt.Errorf("firecracker PUT /snapshot/create: %w", context.DeadlineExceeded)
	x.m.session = &suspendFaultBackend{exitedSourceBackend: x.b, captureErr: checkpointSuspendFailure("snapshot_create", cut)}
	if _, err := x.m.suspend(ctx, x.suspend, x.observe); CheckpointSuspendFailureCause(err).Stage != "snapshot_create" {
		t.Fatal("fixture suspend", err)
	}
	start := x.suspend.Source.StartOperationID
	f := &r4Fixture{x: x, jail: filepath.Join(x.m.p.Workspace, "persistent-disks", start, "jails", "firecracker", start, "root"), capture: filepath.Join(x.m.p.Workspace, "checkpoint-captures", x.suspend.CheckpointID)}
	if err := os.MkdirAll(f.jail, 0700); err != nil {
		t.Fatal(err)
	}
	for name, size := range map[string]int64{"memory.bin": 1 << 20, "state.bin": 14749} {
		writeOwned(t, f.output(name), size, int(x.m.p.UID), int(x.m.p.GID))
	}
	writeOwned(t, filepath.Join(f.jail, "vmlinux"), 6, int(x.m.p.UID), int(x.m.p.GID))
	if err := os.MkdirAll(f.capture, 0700); err != nil {
		t.Fatal(err)
	}
	for name, size := range map[string]int64{checkpoint.RootFileName: 4096, checkpoint.DataFileName: 4096, checkpoint.MemoryFileName: 1 << 20, checkpoint.StateFileName: 14749} {
		writeOwned(t, filepath.Join(f.capture, name), size, os.Geteuid(), os.Getegid())
	}
	f.writePrepared(t)
	// The helper restart: no session, no lock, no manager.
	x.m.session = nil
	if x.m.lock != nil {
		x.m.lock.Close()
		x.m.lock = nil
	}
	x.f.managers = map[string]*PersistentManager{}
	o, err := x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(x))
	if err != nil || o.Class != SuspendResidueOwnerLost || len(o.Residue) != 6 || o.Runtime != nil {
		t.Fatalf("fixture probe: %+v %v", o, err)
	}
	f.o = o
	f.c = SuspendResidueDisposalCommand{Version: 1, OperationID: disposalOperationID, Observation: o, IssuedAt: time.Now().UTC()}
	if !f.c.Valid() {
		t.Fatal("fixture command")
	}
	return f
}

// writePrepared writes the source's prepared ownership record pinning the
// jail root by device and inode.
func (f *r4Fixture) writePrepared(t *testing.T) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(f.jail, &st); err != nil {
		t.Fatal(err)
	}
	p, s := f.x.m.p, f.x.suspend.Source
	record := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: s.StartOperationID, CommandSHA256: s.StartCommandSHA256, ProfileSHA256: profileHash(p), RuntimeProfileSHA256: p.RuntimeProfileSHA256, NetworkMode: "isolated_no_nic", RuntimeUID: p.UID, RuntimeGID: p.GID, BootID: "01234567-89ab-cdef-0123-456789abcdef", Helper: ProcessIdentity{PID: 2000000001, StartTicks: 1}, Work: ObjectIdentity{1, 1}, Jail: ObjectIdentity{uint64(st.Dev), st.Ino}, RootDisk: ObjectIdentity{1, 2}, DataDisk: ObjectIdentity{1, 3}, Cgroup: ObjectIdentity{1, 4}, Namespace: ObjectIdentity{1, 5}, RootSize: 1, DataSize: 1, PreparedAtUTC: time.Now().UTC()}
	if err := record.Validate(); err != nil {
		t.Fatal("prepared fixture", err)
	}
	work, dir, err := ownershipDir(p.Workspace, true)
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	defer dir.Close()
	if err = ownershipWrite(dir, s.StartOperationID+".prepared.json", record); err != nil {
		t.Fatal(err)
	}
}

func (f *r4Fixture) output(name string) string {
	return filepath.Join(f.jail, "checkpoint-"+f.x.suspend.CheckpointID+"-"+name)
}

func (f *r4Fixture) journal(suffix string) string {
	return filepath.Join(f.x.m.p.Workspace, "persistent-checkpoints", f.x.suspend.Source.SuspendOperationID+suffix)
}

func (f *r4Fixture) dispose(hook func(string) error) (ExecutedReceipt[SuspendResidueDisposalResult], error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return f.x.f.disposeSuspendResidueReceipt(ctx, f.c, hook)
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// residueLeft lists the observed objects still in place.
func (f *r4Fixture) residueLeft(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, name := range []string{"memory.bin", "state.bin"} {
		if exists(t, f.output(name)) {
			out = append(out, "jail/"+name)
		}
	}
	for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		if exists(t, filepath.Join(f.capture, name)) {
			out = append(out, "capture/"+name)
		}
	}
	return out
}

// CKP-105 follow-up S5b through real root records: the R4 disposal removes
// the two jail outputs and the capture staging by identity, keeps every other
// jail file, writes its intent before the first unlink and the failed receipt
// after the second trace check. The suspend is settled (it holds nothing), a
// replay returns the same receipt, and the owner is a dead owner that only
// the retirement paths (dead-owner retirement, delete) accept: start and
// restart stay fenced (owner decision Q6).
func TestSuspendResidueDisposalR4ThroughRealRecords(t *testing.T) {
	f := newR4Fixture(t)
	ctx := context.Background()
	var removed []string
	out, err := f.dispose(func(at string) error {
		if strings.HasPrefix(at, "removed:") {
			if !exists(t, f.journal(suspendDisposeIntentSuffix)) {
				t.Error("an object was removed before the durable intent")
			}
			removed = append(removed, strings.TrimPrefix(at, "removed:"))
		}
		return nil
	})
	if err != nil || out.Replayed() || !out.Result.ValidFor(f.c) {
		t.Fatalf("%+v %v", out, err)
	}
	if len(removed) != 6 || len(f.residueLeft(t)) != 0 || exists(t, f.capture) {
		t.Fatalf("removed %v, left %v", removed, f.residueLeft(t))
	}
	if !exists(t, filepath.Join(f.jail, "vmlinux")) || !exists(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-captures")) {
		t.Fatal("the disposal removed something that was never residue")
	}
	for _, suffix := range []string{suspendIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix} {
		if !exists(t, f.journal(suffix)) {
			t.Fatal("settled failure record missing", suffix)
		}
	}
	raw, err := os.ReadFile(f.journal(suspendFailedSuffix))
	if want, _ := json.Marshal(out.Result); err != nil || string(raw) != string(want) {
		t.Fatal("receipt bytes", err)
	}
	g, err := readCheckpointAccountingProjection(ctx, f.x.m.p)
	if err != nil || g.active || g.present || g.diskMiB != 0 || len(g.suspends) != 0 || len(g.settledSuspends) != 1 || len(g.suspendFailed) != 1 {
		t.Fatalf("projection: active %v present %v disk %d suspends %d settled %d: %v", g.active, g.present, g.diskMiB, len(g.suspends), len(g.settledSuspends), err)
	}
	// Q6: the retirement fence admits the dead owner; every other path
	// keeps the lifecycle fence.
	if err = checkpointRetirementFence(f.x.m.p.Workspace); err != nil {
		t.Fatal("retirement fence", err)
	}
	if err = checkpointLifecycleFence(f.x.m.p.Workspace); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("lifecycle fence lifted for a settled failure", err)
	}
	dead := &PersistentManager{ctx: ctx, p: f.x.m.p}
	start := f.x.suspend.Source
	if _, err = dead.Start(ctx, start.StartOperationID, start.StartCommandSHA256); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("start of a disposed owner", err)
	}
	if _, err = dead.Restart(ctx, RestartSpec{OperationID: strings.Repeat("9", 32), CommandSHA256: start.StartCommandSHA256, PreviousOperationID: start.StartOperationID, PreviousCommandSHA256: start.StartCommandSHA256, DiskOwnerOperationID: start.DiskOwnerOperationID, Generation: 2}); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("restart of a disposed owner", err)
	}
	if _, err = dead.Delete(ctx, start.StartOperationID, start.StartCommandSHA256, strings.Repeat("8", 32)); errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("delete still fenced", err)
	}
	// Replay and lookup answer the same receipt; nothing runs again.
	again, err := f.dispose(func(at string) error {
		t.Error("replay reached", at)
		return nil
	})
	if err != nil || !again.Replayed() || again.Result.CommandSHA256 != out.Result.CommandSHA256 || !again.Result.CompletedAt.Equal(out.Result.CompletedAt) {
		t.Fatalf("replay %+v %v", again, err)
	}
	found, ok, intent, err := f.x.f.LookupSuspendResidueDisposal(ctx, f.c)
	if err != nil || !ok || !intent || !found.ValidFor(f.c) {
		t.Fatal("lookup", ok, intent, err)
	}
	other := f.c
	other.OperationID = strings.Repeat("6", 31) + "7"
	if _, err = f.x.f.disposeSuspendResidueReceipt(ctx, other, nil); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("another disposal of the settled suspend", err)
	}
	if o, err := f.x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(f.x)); err == nil {
		t.Fatalf("settled suspend observed: %+v", o)
	}
}

// Each refusal before the receipt, through real records. Nothing is removed
// unless the intent is durable, and nothing is ever outside the fixed names.
func TestSuspendResidueDisposalRefusesWhatItCannotProve(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *r4Fixture)
		hook    func(*testing.T, *r4Fixture, string) error
		want    error
		intent  bool
		intact  bool
	}{
		{name: "residue changed before the first attempt", prepare: func(t *testing.T, f *r4Fixture) {
			if err := os.Remove(f.output("state.bin")); err != nil {
				t.Fatal(err)
			}
		}, want: ErrSuspendDisposalStale},
		{name: "inode substituted", prepare: func(t *testing.T, f *r4Fixture) {
			swap := filepath.Join(f.jail, "swap")
			writeOwned(t, swap, 1<<20, int(f.x.m.p.UID), int(f.x.m.p.GID))
			if err := os.Rename(swap, f.output("memory.bin")); err != nil {
				t.Fatal(err)
			}
		}, want: ErrSuspendDisposalStale},
		{name: "hard link", prepare: func(t *testing.T, f *r4Fixture) {
			if err := os.Link(f.output("memory.bin"), filepath.Join(f.jail, "second-name")); err != nil {
				t.Fatal(err)
			}
		}, want: ErrSuspendDisposalStale, intact: true},
		{name: "foreign capture file", prepare: func(t *testing.T, f *r4Fixture) {
			writeOwned(t, filepath.Join(f.capture, "extra"), 1, os.Geteuid(), os.Getegid())
		}, want: ErrSuspendDisposalStale, intact: true},
		{name: "jail reached through a symlink", prepare: func(t *testing.T, f *r4Fixture) {
			if err := os.Rename(f.jail, f.jail+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(f.jail)+".real", f.jail); err != nil {
				t.Fatal(err)
			}
		}, want: ErrRecoveryRequired},
		{name: "jail substituted", prepare: func(t *testing.T, f *r4Fixture) {
			if err := os.Rename(f.jail, f.jail+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.jail, 0700); err != nil {
				t.Fatal(err)
			}
			for name, size := range map[string]int64{"memory.bin": 1 << 20, "state.bin": 14749} {
				writeOwned(t, f.output(name), size, int(f.x.m.p.UID), int(f.x.m.p.GID))
			}
		}, want: ErrRecoveryRequired},
		{name: "live owner", prepare: func(t *testing.T, f *r4Fixture) {
			fd, err := unix.Open(f.jail, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unix.Close(fd) })
			identity := f.x.b.identity
			f.x.m.session = &probeLiveBackend{suspendFaultBackend: &suspendFaultBackend{exitedSourceBackend: f.x.b}, owner: suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}, identity: &identity, jailfd: fd}
			lock, err := persistentProfileLock(f.x.m.p)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { lock.Close() })
			f.x.m.lock = lock
			f.x.f.managers = map[string]*PersistentManager{f.x.suspend.Source.DiskOwnerOperationID: f.x.m}
		}, want: ErrSuspendDisposalOwnerLive, intact: true},
		// LNX-23: the owner's pidfd probe failed, so it may be alive. The
		// disposal removes nothing and writes no intent.
		{name: "owner liveness unknown", prepare: func(t *testing.T, f *r4Fixture) {
			fd, err := unix.Open(f.jail, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unix.Close(fd) })
			f.x.m.session = &probeLiveBackend{suspendFaultBackend: &suspendFaultBackend{exitedSourceBackend: f.x.b}, owner: suspendResidueOwner{Session: true, Unknown: true}, jailfd: fd}
			lock, err := persistentProfileLock(f.x.m.p)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { lock.Close() })
			f.x.m.lock = lock
			f.x.f.managers = map[string]*PersistentManager{f.x.suspend.Source.DiskOwnerOperationID: f.x.m}
		}, want: ErrSuspendDisposalStale, intact: true},
		{name: "publication traced before the disposal", prepare: func(t *testing.T, f *r4Fixture) {
			writeOwned(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-artifacts", f.x.suspend.CheckpointID+".provenance.json"), 1, os.Geteuid(), os.Getegid())
		}, want: ErrSuspendDisposalPublicationTraced, intact: true},
		{name: "publication traced after the removal", hook: func(t *testing.T, f *r4Fixture, at string) error {
			if at == "residue_removed" {
				writeOwned(t, filepath.Join(f.x.m.p.Workspace, "checkpoint-artifacts", f.x.suspend.CheckpointID+".provenance.json"), 1, os.Geteuid(), os.Getegid())
			}
			return nil
		}, want: ErrSuspendDisposalPublicationTraced, intent: true},
		{name: "inode swapped after the intent", hook: func(t *testing.T, f *r4Fixture, at string) error {
			if at == "intent_written" {
				swap := filepath.Join(f.jail, "swap")
				writeOwned(t, swap, 1<<20, int(f.x.m.p.UID), int(f.x.m.p.GID))
				if err := os.Rename(swap, f.output("memory.bin")); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true},
		{name: "symlink after the intent", hook: func(t *testing.T, f *r4Fixture, at string) error {
			if at == "intent_written" {
				if err := os.Remove(f.output("memory.bin")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("vmlinux", f.output("memory.bin")); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}, want: ErrRecoveryRequired, intent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newR4Fixture(t)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			before := f.residueLeft(t)
			var hook func(string) error
			if tc.hook != nil {
				hook = func(at string) error { return tc.hook(t, f, at) }
			}
			_, err := f.dispose(hook)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if exists(t, f.journal(suspendDisposeIntentSuffix)) != tc.intent {
				t.Fatal("intent durable:", !tc.intent)
			}
			if exists(t, f.journal(suspendFailedSuffix)) {
				t.Fatal("a refused disposal wrote its receipt")
			}
			if tc.intact && strings.Join(f.residueLeft(t), ",") != strings.Join(before, ",") {
				t.Fatalf("residue changed: %v -> %v", before, f.residueLeft(t))
			}
			if !tc.intent && strings.Join(f.residueLeft(t), ",") != strings.Join(before, ",") {
				t.Fatal("an object was removed without the intent")
			}
			if !exists(t, filepath.Join(f.jail, "vmlinux")) && !strings.Contains(tc.name, "jail") {
				t.Fatal("a non-residue file was removed")
			}
		})
	}
}

// Crash at every step: a failure at each named boundary leaves either no
// intent and every object (before the intent), or the intent and a subset of
// the observation; the next attempt with a fresh grant completes the same
// disposal, accepting a missing object only under that intent. The lookup
// answers intent_without_result in between.
func TestSuspendResidueDisposalCrashMatrix(t *testing.T) {
	stages := []string{"classified", "intent_written", "removed:jail/checkpoint-%s-memory.bin", "removed:capture/" + checkpoint.MemoryFileName, "residue_removed", "before_receipt"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			f := newR4Fixture(t)
			at := stage
			if strings.Contains(stage, "%s") {
				at = fmt.Sprintf(stage, f.x.suspend.CheckpointID)
			}
			crash := errors.New("helper crash")
			_, err := f.dispose(func(s string) error {
				if s == at {
					return crash
				}
				return nil
			})
			if !errors.Is(err, crash) {
				t.Fatal("crash", err)
			}
			intent := stage != "classified"
			if exists(t, f.journal(suspendDisposeIntentSuffix)) != intent || exists(t, f.journal(suspendFailedSuffix)) {
				t.Fatal("journal after the crash")
			}
			if !intent && len(f.residueLeft(t)) != 6 {
				t.Fatal("removed before the intent")
			}
			_, found, gotIntent, err := f.x.f.LookupSuspendResidueDisposal(context.Background(), f.c)
			if err != nil || found || gotIntent != intent {
				t.Fatal("lookup after the crash", found, gotIntent, err)
			}
			// The projection holds the unsettled suspend (active).
			g, err := readCheckpointAccountingProjection(context.Background(), f.x.m.p)
			if err != nil || !g.active || len(g.suspends) != 1 {
				t.Fatal("projection after the crash", err)
			}
			out, err := f.dispose(nil)
			if err != nil || !out.Result.ValidFor(f.c) || out.Replayed() {
				t.Fatalf("recovery %+v %v", out, err)
			}
			if len(f.residueLeft(t)) != 0 || exists(t, f.capture) || !exists(t, filepath.Join(f.jail, "vmlinux")) {
				t.Fatal("recovery left residue", f.residueLeft(t))
			}
		})
	}
}

// A missing object is accepted only under an intent an earlier attempt
// wrote: removing one after the intent of the same attempt refuses.
func TestSuspendResidueDisposalMissingObjectNeedsEarlierIntent(t *testing.T) {
	f := newR4Fixture(t)
	_, err := f.dispose(func(at string) error {
		if at == "intent_written" {
			if err := os.Remove(f.output("state.bin")); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	if !errors.Is(err, ErrSuspendDisposalStale) || exists(t, f.journal(suspendFailedSuffix)) {
		t.Fatal("missing object under this attempt's own intent", err)
	}
	if out, err := f.dispose(nil); err != nil || !out.Result.ValidFor(f.c) {
		t.Fatal("replay under the earlier intent", err)
	}
}

// A helper crash during an abort (S3) leaves the abort intent without its
// receipt and kills the guest: the case is R4, and the disposal settles it
// with the abort intent beside (the four-record settled failure).
func TestSuspendResidueDisposalAfterAbortCrash(t *testing.T) {
	a := newAbortFixture(t, "Paused", true, true)
	crash := errors.New("helper crash")
	if _, err := a.abort(func(at string) error {
		if at == "removed:jail/checkpoint-"+a.x.suspend.CheckpointID+"-memory.bin" {
			return crash
		}
		return nil
	}); !errors.Is(err, crash) {
		t.Fatal("abort crash", err)
	}
	ctx := context.Background()
	a.x.m.session = nil
	if a.x.m.lock != nil {
		a.x.m.lock.Close()
		a.x.m.lock = nil
	}
	a.x.f.managers = map[string]*PersistentManager{}
	o, err := a.x.f.ProbeSuspendRecovery(ctx, suspendProbeOf(a.x))
	if err != nil || o.Class != SuspendResidueOwnerLost {
		t.Fatalf("probe after the crash: %+v %v", o, err)
	}
	c := SuspendResidueDisposalCommand{Version: 1, OperationID: disposalOperationID, Observation: o, IssuedAt: time.Now().UTC()}
	out, err := a.x.f.disposeSuspendResidueReceipt(ctx, c, nil)
	if err != nil || !out.Result.ValidFor(c) {
		t.Fatal("disposal after the abort crash", err)
	}
	g, err := readCheckpointAccountingProjection(ctx, a.x.m.p)
	if err != nil || g.present || g.active || g.settledNames != 4 || len(g.suspendAborts) != 1 || len(g.suspendFailed) != 1 {
		t.Fatal("projection of the four-record settled failure", err)
	}
	names, err := os.ReadDir(filepath.Join(a.x.m.p.Workspace, "persistent-checkpoints"))
	if err != nil || len(names) != 4 {
		t.Fatal("journal", len(names), err)
	}
	if err = checkpointRetirementFence(a.x.m.p.Workspace); err != nil {
		t.Fatal("retirement fence", err)
	}
	// The abort can never finish now.
	a.x.m.session = a.b
	if _, err = a.abort(nil); err == nil {
		t.Fatal("abort of a disposed suspend")
	}
}

// SEC-90: the disposal's intent and receipt are created below the journal
// descriptor it opened, never by path. Once the journal is open (before the
// intent) or after the intent, the opened persistent-checkpoints directory is
// moved away and a directory holding the same names takes its path
// ("replaced"), or nothing does ("missing"): the records land in the opened
// directory only, and the path gets none.
func TestSuspendResidueDisposalWritesBelowOpenedJournal(t *testing.T) {
	for _, stage := range []string{"journal_opened", "intent_written"} {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(stage+"/"+phase, func(t *testing.T) {
				f := newR4Fixture(t)
				path := filepath.Join(f.x.m.p.Workspace, "persistent-checkpoints")
				moved := path + ".opened"
				out, err := f.dispose(func(at string) error {
					if at != stage {
						return nil
					}
					if err := os.Rename(path, moved); err != nil {
						t.Fatal(err)
					}
					if phase == "replaced" {
						if err := os.Mkdir(path, 0o700); err != nil {
							t.Fatal(err)
						}
						entries, err := os.ReadDir(moved)
						if err != nil {
							t.Fatal(err)
						}
						for _, e := range entries {
							raw, err := os.ReadFile(filepath.Join(moved, e.Name()))
							if err != nil {
								t.Fatal(err)
							}
							if err = os.WriteFile(filepath.Join(path, e.Name()), raw, 0o600); err != nil {
								t.Fatal(err)
							}
						}
					}
					return nil
				})
				if err != nil || !out.Result.ValidFor(f.c) {
					t.Fatal("disposal", err)
				}
				id := f.x.suspend.Source.SuspendOperationID
				if !exists(t, filepath.Join(moved, id+suspendFailedSuffix)) || !exists(t, filepath.Join(moved, id+suspendDisposeIntentSuffix)) {
					t.Fatal("the records are not in the opened journal")
				}
				if phase == "missing" {
					if exists(t, path) {
						t.Fatal("a journal was created at the path")
					}
					return
				}
				if exists(t, filepath.Join(path, id+suspendFailedSuffix)) {
					t.Fatal("the receipt was written by path")
				}
				if stage == "journal_opened" && exists(t, filepath.Join(path, id+suspendDisposeIntentSuffix)) {
					t.Fatal("the intent was written by path")
				}
			})
		}
	}
}

// SEC-90: the disposal closes the journal descriptor it opens. The garbage
// collector is off while descriptors are counted, so an *os.File left to its
// finalizer counts as a leak.
func TestSuspendResidueDisposalClosesJournal(t *testing.T) {
	f := newR4Fixture(t)
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)
	before := open()
	if out, err := f.dispose(nil); err != nil || !out.Result.ValidFor(f.c) {
		t.Fatal("disposal", err)
	}
	if after := open(); after > before {
		t.Fatalf("%d descriptors open before the disposal, %d after", before, after)
	}
}

// SEC-90: the fence's settled-journal reader reads every record below the
// descriptor it is given. A settled failure's journal is opened, moved away,
// and nothing ("missing") or an empty directory ("replaced") takes its
// path: the reader must still find the settled failure (a read by path
// finds nothing).
func TestSettledSuspendJournalKindsReadsBelowDescriptor(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			f := newR4Fixture(t)
			if out, err := f.dispose(nil); err != nil || !out.Result.ValidFor(f.c) {
				t.Fatal("disposal", err)
			}
			path := filepath.Join(f.x.m.p.Workspace, "persistent-checkpoints")
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			names, err := dir.Readdirnames(-1)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Rename(path, path+".opened"); err != nil {
				t.Fatal(err)
			}
			if phase == "replaced" {
				if err = os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if aborted, failed, ok := settledSuspendJournalKinds(dir, names); !ok || aborted != 0 || failed != 1 {
				t.Fatalf("settled journal below the descriptor: aborted %d, failed %d, ok %v", aborted, failed, ok)
			}
		})
	}
}
