//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakePersistent struct {
	stops int
	err   error
}

func (f *fakePersistent) Inspect(context.Context) (Evidence, error) {
	return Evidence{VMState: "Running"}, nil
}
func (f *fakePersistent) Stop() error { f.stops++; return f.err }
func persistentFixture(t *testing.T) *PersistentManager {
	p, _ := fixture(t)
	return &PersistentManager{ctx: context.Background(), p: p}
}
func historyFixture(t *testing.T, m *PersistentManager, complete bool) PersistentStatus {
	t.Helper()
	dir := filepath.Join(m.p.Workspace, "persistent")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: testID, ProfileSHA256: profileHash(m.p), CommandSHA256: strings.Repeat("a", 64), StartedAt: time.Now().UTC(), State: "starting", NetworkMode: "isolated_no_nic"}
	if e := writeExclusive(dir, testID+".intent.json", r); e != nil {
		t.Fatal(e)
	}
	if complete {
		now := r.StartedAt.Add(time.Second)
		r.State = "stopped"
		r.StoppedAt = &now
		r.Evidence.CleanupVerified = true
		if e := writeExclusive(dir, testID+".stopped.json", r); e != nil {
			t.Fatal(e)
		}
	}
	return r
}
func TestPersistentTerminalReplayNeverRelaunches(t *testing.T) {
	m := persistentFixture(t)
	expected := historyFixture(t, m, true)
	r, e := m.Start(context.Background(), testID, expected.CommandSHA256)
	if e != nil || !reflect.DeepEqual(r, expected) {
		t.Fatal(r, e)
	}
	if _, e = m.Start(context.Background(), testID, strings.Repeat("b", 64)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	r, e = m.Stop(context.Background(), testID)
	if e != nil || !reflect.DeepEqual(r, expected) {
		t.Fatal(r, e)
	}
}
func TestPersistentRestartUncertaintyBlocksWithoutAdoption(t *testing.T) {
	m := persistentFixture(t)
	r := historyFixture(t, m, false)
	if _, e := m.Start(context.Background(), testID, r.CommandSHA256); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if _, e := m.Inspect(context.Background(), testID); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if _, e := m.Stop(context.Background(), testID); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
}
func TestPersistentShutdownAttemptsCleanupEvenWhenJournalFails(t *testing.T) {
	m := persistentFixture(t)
	backend := &fakePersistent{}
	m.session = backend
	m.active = PersistentStatus{OperationID: testID}
	if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent"), []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.stopLocked(); e == nil || backend.stops != 1 || m.session != nil {
		t.Fatal("journal failure abandoned child", e, backend.stops)
	}
}
func TestPersistentActiveLockExcludesSmoke(t *testing.T) {
	m := persistentFixture(t)
	lock, e := persistentLock(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	_, runner := fixture(t)
	if _, e = run(context.Background(), m.p, testID, runner, fixedGeneration); !errors.Is(e, ErrBusy) || runner.calls != 0 {
		t.Fatal(e)
	}
}
func TestPersistentOrphanStartedReceiptBlocks(t *testing.T) {
	m := persistentFixture(t)
	r := historyFixture(t, m, true)
	dir := filepath.Join(m.p.Workspace, "persistent")
	r.OperationID = "1123456789abcdef0123456789abcdef"
	if e := writeExclusive(dir, r.OperationID+".started.json", r); e != nil {
		t.Fatal(e)
	}
	if _, e := m.history(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
}

func TestPersistentHistoricalObservationWhileAnotherOwnedGuestRuns(t *testing.T) {
	for _, reason := range []string{"valid", "unowned intent", "active mismatch"} {
		t.Run(reason, func(t *testing.T) {
			m := persistentFixture(t)
			historical := historyFixture(t, m, true)
			active := historical
			active.OperationID = strings.Repeat("b", 32)
			active.State = "starting"
			active.StoppedAt = nil
			active.Evidence = Evidence{}
			dir := filepath.Join(m.p.Workspace, "persistent")
			if e := writeExclusive(dir, active.OperationID+".intent.json", active); e != nil {
				t.Fatal(e)
			}
			lock, e := persistentLock(m.p.Workspace)
			if e != nil {
				t.Fatal(e)
			}
			m.lock = lock
			defer m.releaseLock()
			backend := &fakePersistent{}
			m.session = backend
			m.active = active
			if reason == "unowned intent" {
				other := active
				other.OperationID = strings.Repeat("c", 32)
				if e = writeExclusive(dir, other.OperationID+".intent.json", other); e != nil {
					t.Fatal(e)
				}
			}
			if reason == "active mismatch" {
				m.active.CommandSHA256 = strings.Repeat("d", 64)
			}
			for _, call := range []func(context.Context, string) (PersistentStatus, error){m.Inspect, m.Stop} {
				r, e := call(context.Background(), historical.OperationID)
				if reason == "valid" {
					if e != nil || !reflect.DeepEqual(r, historical) {
						t.Fatal(r, e)
					}
				} else if !errors.Is(e, ErrRecoveryRequired) {
					t.Fatal("unknown ownership did not block", e)
				}
			}
			if backend.stops != 0 || m.session != backend || m.active.OperationID != active.OperationID {
				t.Fatal("historical operation changed live owner")
			}
			if reason == "valid" {
				if _, e = m.Inspect(context.Background(), strings.Repeat("d", 32)); !errors.Is(e, ErrNotFound) {
					t.Fatal(e)
				}
				if _, e = m.Inspect(context.Background(), active.OperationID); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestCleanFailedStartPersistsTerminalProofWithoutRelaunch(t *testing.T) {
	m := persistentFixture(t)
	intent := historyFixture(t, m, false)
	failure := errors.New("network setup failed")
	dir := sec90Genuine(t, filepath.Join(m.p.Workspace, persistentJournalName))
	stopped, e := m.failedCleanStart(dir, intent, failure)
	if !errors.Is(e, failure) || !stopped.ValidObservation() || stopped.StartedSuccessfully() {
		t.Fatal(stopped, e)
	}
	replay, e := m.Start(context.Background(), intent.OperationID, intent.CommandSHA256)
	if e != nil || !reflect.DeepEqual(replay, stopped) {
		t.Fatal("failed startup not terminal", replay, e)
	}
}
