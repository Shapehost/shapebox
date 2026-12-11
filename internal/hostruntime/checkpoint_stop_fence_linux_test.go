//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CKP-121: the authorized stop takes the checkpoint stop path only when the
// lifecycle fence refuses because checkpoint records own the workspace. Every
// other fence refusal fails closed with the fence's own error, as Start, Stop
// and Restart do. Each case starts from a checkpoint-owned workspace whose
// stop already completed, so a checkpoint path reached on any other refusal
// would replay that stop as a success. The path taken is read from the
// journal opens: the fence opens the checkpoint journal once and the
// checkpoint stop path opens it again.
func TestAuthorizedStopTakesCheckpointPathOnlyWhenCheckpointOwned(t *testing.T) {
	type outcome int
	const (
		checkpointPath outcome = iota
		ordinaryPath
		failClosed
	)
	settledNames := func(id string) []string {
		return []string{id + suspendIntentSuffix, id + suspendAbortIntentSuffix, id + suspendAbortReceiptSuffix}
	}
	clearJournal := func(t *testing.T, dir string) {
		names, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if err = os.Remove(filepath.Join(dir, n.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name string
		// arm changes the fixture; it returns a journal open hook, or nil.
		arm  func(t *testing.T, ws, journal string) func(*os.File)
		want outcome
		// err is the error a fail-closed or ordinary case returns.
		err error
	}{
		{name: "owned", want: checkpointPath},
		{name: "absent", want: ordinaryPath, err: ErrNotFound, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			if err := os.RemoveAll(journal); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{name: "empty", want: ordinaryPath, err: ErrNotFound, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			clearJournal(t, journal)
			return nil
		}},
		{name: "io-error", want: failClosed, err: ErrRecoveryRequired, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			// The fence's journal descriptor fails under its listing.
			first := true
			return func(d *os.File) {
				if first {
					first = false
					d.Close()
				}
			}
		}},
		{name: "swapped", want: failClosed, err: ErrRecoveryRequired, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			// The journal the fence opened is replaced at its name by a
			// copy of its records before the fence's last checks: the
			// fence refuses it as damaged, not as an owner.
			first := true
			return func(*os.File) {
				if !first {
					return
				}
				first = false
				moved := journal + ".moved"
				if err := os.Rename(journal, moved); err != nil {
					t.Error(err)
					return
				}
				if err := os.Mkdir(journal, 0700); err != nil {
					t.Error(err)
					return
				}
				entries, err := os.ReadDir(moved)
				if err != nil {
					t.Error(err)
					return
				}
				for _, e := range entries {
					b, err := os.ReadFile(filepath.Join(moved, e.Name()))
					if err == nil {
						err = os.WriteFile(filepath.Join(journal, e.Name()), b, 0600)
					}
					if err != nil {
						t.Error(err)
						return
					}
				}
			}
		}},
		{name: "recovery-required", want: failClosed, err: ErrRecoveryRequired, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			// An exec retirement directory that is not exactly the committed
			// state: the exec retirement fence refuses.
			dir := filepath.Join(ws, execRetirementFamily)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "state.pending.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{name: "untrusted-exec-retirement", want: failClosed, err: errUntrustedNamespace, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			if err := os.Symlink(t.TempDir(), filepath.Join(ws, execRetirementFamily)); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{name: "malformed", want: failClosed, err: ErrRecoveryRequired, arm: func(t *testing.T, ws, journal string) func(*os.File) {
			// Records named as one settled suspend abort that do not decode.
			clearJournal(t, journal)
			for _, n := range settledNames("a1b2c3d4e5f60718293a4b5c6d7e8f90") {
				if err := os.WriteFile(filepath.Join(journal, n), []byte("not json"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, status, stopID := checkpointStoppedReplayFixture(t)
			ws := m.p.Workspace
			journal := filepath.Join(ws, checkpointJournalName)
			var hook func(*os.File)
			if c.arm != nil {
				hook = c.arm(t, ws, journal)
			}
			before, _ := os.ReadDir(journal)
			opens := 0
			checkpointJournalOpenedHook = func(d *os.File) {
				opens++
				if hook != nil {
					hook(d)
				}
			}
			t.Cleanup(func() { checkpointJournalOpenedHook = nil })
			got, err := m.StopAuthorized(context.Background(), status.OperationID, status.CommandSHA256, stopID)
			checkpointJournalOpenedHook = nil
			switch c.want {
			case checkpointPath:
				if err != nil || got.State != "stopped" || got.Shutdown == nil || got.Shutdown.StopOperationID != stopID || opens != 2 {
					t.Fatalf("checkpoint-owned stop: state %q, journal opens %d, %v", got.State, opens, err)
				}
			case ordinaryPath:
				if !errors.Is(err, c.err) || opens > 1 {
					t.Fatalf("unfenced stop: journal opens %d, %v, want %v on the ordinary path", opens, err, c.err)
				}
			case failClosed:
				if err == nil || !errors.Is(err, c.err) || opens > 1 || got.State != "" {
					t.Fatalf("fenced stop: state %q, journal opens %d, %v, want %v without the checkpoint path", got.State, opens, err, c.err)
				}
				// The error is the fence's, as the sibling entry points report it.
				if fence := checkpointLifecycleFence(ws); c.name != "io-error" && (fence == nil || err.Error() != fence.Error()) {
					t.Fatalf("stop refused with %v, fence refuses with %v", err, fence)
				}
			}
			if c.want != checkpointPath {
				after, _ := os.ReadDir(journal)
				if !slices.EqualFunc(before, after, func(a, b os.DirEntry) bool { return a.Name() == b.Name() }) {
					t.Fatal("refused stop changed the checkpoint journal")
				}
				for _, family := range []string{persistentShutdownFamily, persistentJournalName} {
					if _, e := os.Lstat(filepath.Join(ws, family)); !os.IsNotExist(e) {
						t.Fatalf("refused stop created %s: %v", family, e)
					}
				}
			}
		})
	}
}

// CKP-121: the fence reports checkpoint ownership only for records it does
// not refuse otherwise, and its error is unchanged for every caller.
func TestCheckpointStopFenceOwnershipIsTheFenceRefusal(t *testing.T) {
	m, _, _ := checkpointStoppedReplayFixture(t)
	ws := m.p.Workspace
	owned, err := checkpointStopFence(ws)
	if !owned || !errors.Is(err, ErrRecoveryRequired) || checkpointLifecycleFence(ws) != err {
		t.Fatal("owned journal", owned, err)
	}
	if err = os.Symlink(t.TempDir(), filepath.Join(ws, execRetirementFamily)); err != nil {
		t.Fatal(err)
	}
	owned, err = checkpointStopFence(ws)
	if owned || !errors.Is(err, errUntrustedNamespace) || checkpointLifecycleFence(ws) != err {
		t.Fatal("exec retirement refusal reported as ownership", owned, err)
	}
	if owned, err = checkpointStopFence(t.TempDir()); owned || err != nil {
		t.Fatal("absent journal", owned, err)
	}
}

// CKP-121: a suspend settled as failed (S5b) leaves a dead owner, not a
// checkpoint-owned runtime: the authorized stop fails closed with the
// lifecycle fence's refusal and never reaches the checkpoint stop path.
func TestAuthorizedStopFailsClosedBesideSettledFailure(t *testing.T) {
	m, _, dir, _, _ := settledFailureRetirementFixture(t)
	owned, err := checkpointStopFence(m.p.Workspace)
	if owned || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("settled failure reported as checkpoint ownership", owned, err)
	}
	before, _ := os.ReadDir(dir)
	opens := 0
	checkpointJournalOpenedHook = func(*os.File) { opens++ }
	t.Cleanup(func() { checkpointJournalOpenedHook = nil })
	_, err = m.StopAuthorized(context.Background(), testID, strings.Repeat("a", 64), strings.Repeat("9", 32))
	checkpointJournalOpenedHook = nil
	if !errors.Is(err, ErrRecoveryRequired) || opens > 1 {
		t.Fatalf("stop beside a settled failure: journal opens %d, %v", opens, err)
	}
	after, _ := os.ReadDir(dir)
	if !slices.EqualFunc(before, after, func(a, b os.DirEntry) bool { return a.Name() == b.Name() }) {
		t.Fatal("refused stop changed the checkpoint journal")
	}
}

// CKP-121: the fleet's authorized stop opens a checkpoint activity only for
// a checkpoint-owned workspace. Any other fence refusal reaches the manager,
// which fails closed with the fence's error, even when the call's context is
// already done (a checkpoint activity would refuse it as busy first), and no
// activity is left behind.
func TestFleetAuthorizedStopFailsClosedWithoutCheckpointActivity(t *testing.T) {
	f := fleetTestFixture(t)
	v := fleetTestRoute(t, f, testID, testID)
	ws := f.managers[testID].p.Workspace
	dir := filepath.Join(ws, execRetirementFamily)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.pending.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if owned, err := checkpointStopFence(ws); owned || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("exec retirement refusal", owned, err)
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{context.Background(), done} {
		_, err := f.StopAuthorized(ctx, testID, v.CommandSHA256, strings.Repeat("9", 32))
		if !errors.Is(err, ErrRecoveryRequired) || errors.Is(err, ErrBusy) {
			t.Fatalf("fleet stop beside an exec retirement refusal: %v", err)
		}
		if len(f.checkpointActivities) != 0 {
			t.Fatal("refused stop left a checkpoint activity")
		}
	}
	for _, family := range []string{persistentShutdownFamily, persistentJournalName} {
		if _, err := os.Lstat(filepath.Join(ws, family)); !os.IsNotExist(err) {
			t.Fatalf("refused stop created %s: %v", family, err)
		}
	}
}
