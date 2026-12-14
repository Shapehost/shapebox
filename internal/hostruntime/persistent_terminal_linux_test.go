package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistentTerminalPublication(t *testing.T) {
	for _, mode := range []string{"failed-start", "stop", "authorized", "failed-inspect"} {
		t.Run(mode, func(t *testing.T) {
			m := persistentFixture(t)
			defer m.releaseLock()
			initial := historyFixture(t, m, false)
			base := filepath.Join(m.p.Workspace, "persistent")
			dir, err := os.Open(base)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			path := filepath.Join(base, testID+".stopped.json")
			if err = os.WriteFile(path, []byte("occupied"), 0600); err != nil {
				t.Fatal(err)
			}
			var got PersistentStatus
			if mode == "failed-start" {
				got, err = m.failedCleanStart(dir, initial, context.DeadlineExceeded)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("missing deadline", err)
				}
			} else {
				m.lock, err = persistentProfileLock(m.p)
				if err != nil {
					t.Fatal(err)
				}
				backend := &authorizedShutdownFake{}
				running := observationFixture()
				running.OperationID, running.CommandSHA256 = testID, initial.CommandSHA256
				running.ProfileSHA256, running.StartedAt = initial.ProfileSHA256, initial.StartedAt
				if !running.ValidObservation() {
					t.Fatal("invalid fixture")
				}
				m.active, m.session = running, backend
				switch mode {
				case "authorized":
					got, err = m.StopAuthorized(context.Background(), testID, initial.CommandSHA256, strings.Repeat("d", 32))
				case "failed-inspect":
					m.active = initial
					got, err = m.failedLiveLaunchLocked(context.DeadlineExceeded)
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("missing deadline", err)
					}
				default:
					got, err = m.Stop(context.Background(), testID)
				}
				if backend.stops != 1 || m.session != nil {
					t.Fatal("backend cleanup did not finish")
				}
			}
			if !errors.Is(err, os.ErrExist) {
				t.Fatal("missing publication error", err)
			}
			if got.ValidObservation() || got.State == "stopped" || got.StoppedAt != nil || got.Evidence.CleanupVerified {
				t.Fatal("failed publication returned terminal proof", got.State, got.ValidObservation())
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != "occupied" {
				t.Fatal("changed original receipt", err)
			}
			m.releaseLock()
			if _, err = m.Start(context.Background(), testID, initial.CommandSHA256); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("incomplete terminal replay", err)
			}
		})
	}
}

func TestFailedLiveLaunchCleanupRetry(t *testing.T) {
	m := persistentFixture(t)
	defer m.releaseLock()
	initial := historyFixture(t, m, false)
	lock, err := persistentProfileLock(m.p)
	if err != nil {
		t.Fatal(err)
	}
	cleanupErr := errors.New("backend exit unconfirmed")
	backend := &fakePersistent{err: cleanupErr}
	m.lock, m.active, m.session = lock, initial, backend
	got, err := m.failedLiveLaunchLocked(context.Canceled)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cleanupErr) || got.ValidObservation() {
		t.Fatal("failed cleanup lost a cause or returned proof", err)
	}
	if m.lock != lock || m.session != backend || backend.stops != 1 {
		t.Fatal("lost ownership")
	}
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent", testID+".stopped.json")); !os.IsNotExist(err) {
		t.Fatal("unexpected terminal", err)
	}
	if another, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
		if another != nil {
			another.Close()
		}
		t.Fatal("second owner not excluded", err)
	}
	backend.err = nil
	got, err = m.Stop(context.Background(), testID)
	if err != nil || !got.ValidObservation() || got.State != "stopped" || got.StartedSuccessfully() || m.lock != nil || m.session != nil || backend.stops != 2 {
		t.Fatal("retry did not publish clean failed startup", err)
	}
	replay, err := m.Start(context.Background(), testID, initial.CommandSHA256)
	if err != nil || !replay.ValidObservation() || replay.State != "stopped" || !replay.StoppedAt.Equal(*got.StoppedAt) || m.session != nil {
		t.Fatal("terminal replay did not settle", err)
	}
}
