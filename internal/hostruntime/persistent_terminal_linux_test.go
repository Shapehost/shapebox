package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPersistentTerminalPublication(t *testing.T) {
	for _, mode := range []string{"failed-start", "stop", "failed-inspect"} {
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

func TestAuthorizedStopLifecyclePublicationFailure(t *testing.T) {
	for _, tc := range []struct {
		name, suffix          string
		syncFailure, displace bool
	}{
		{"cleanup_failure", "stop-intent", false, false},
		{"occupied_intent", "stop-intent", false, false},
		{"occupied_terminal", "stopped", false, false},
		{"visible_intent", "stop-intent", true, false},
		{"visible_terminal", "stopped", true, false},
		{"displaced_intent", "stop-intent", false, true},
		{"displaced_terminal", "stopped", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, backend := activeShutdownFixture(t)
			running, lock := m.active, m.lock
			stopID := strings.Repeat("d", 32)
			dir := filepath.Join(m.p.Workspace, persistentJournalName)
			base := filepath.Join(dir, running.OperationID)
			path := base + "." + tc.suffix + ".json"
			want := os.ErrExist
			if tc.name == "cleanup_failure" {
				want = errors.New("backend cleanup failed")
				backend.err = want
			} else if tc.displace {
				want = ErrRecoveryRequired
				durableHook = func(op durableOp) error {
					if op.Kind == "dirfsync" && op.Label == "dir:"+persistentJournalName && op.Done && op.Err == nil {
						if _, err := os.Stat(path); err == nil {
							if err := os.Rename(dir, dir+".held"); err != nil {
								t.Fatal(err)
							}
							if err := os.Mkdir(dir, 0700); err != nil {
								t.Fatal(err)
							}
						}
					}
					return nil
				}
				defer func() { durableHook = nil }()
			} else if tc.syncFailure {
				// Fail the directory barrier only once the selected lifecycle
				// record is visible. The guest shutdown journal is separate.
				want = errors.New("lifecycle directory sync failed")
				durableHook = func(op durableOp) error {
					if op.Kind == "dirfsync" && op.Label == "dir:"+persistentJournalName && !op.Done {
						if _, err := os.Stat(path); err == nil {
							return want
						}
					}
					return nil
				}
				defer func() { durableHook = nil }()
			} else if err := os.WriteFile(path, []byte("occupied"), 0600); err != nil {
				t.Fatal(err)
			}
			stop := func(id string) (PersistentStatus, error) {
				return m.StopAuthorized(t.Context(), running.OperationID, running.CommandSHA256, id)
			}
			got, err := stop(stopID)
			durableHook = nil
			if !errors.Is(err, want) || got.ValidObservation() || got.Shutdown != nil || got.StoppedAt != nil {
				t.Fatal("publication failure returned proof or lost cause", got.State, err)
			}
			if tc.displace {
				base = filepath.Join(dir+".held", running.OperationID)
				path = base + "." + tc.suffix + ".json"
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			backend.err = nil // A later physical cleanup can now succeed.
			if tc.syncFailure || tc.displace || tc.name == "cleanup_failure" {
				var visible PersistentStatus
				if err = json.Unmarshal(raw, &visible); err != nil || !visible.ValidObservation() {
					t.Fatal("missing visible record", err)
				}
				if tc.suffix == "stopped" && (visible.Shutdown == nil || visible.Shutdown.StopOperationID != stopID) {
					t.Fatal("wrong visible shutdown")
				}
			} else if string(raw) != "occupied" {
				t.Fatal("overwrote lifecycle record")
			}
			assertFenced := func(stops int) {
				t.Helper()
				if !m.unfinishedShutdown || m.session != backend || m.lock != lock || !reflect.DeepEqual(m.active, running) || backend.calls != 1 || backend.stops != stops {
					t.Fatal("changed shutdown ownership or repeated backend call", backend.calls, backend.stops)
				}
				if other, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
					if other != nil {
						other.Close()
					}
					t.Fatal("second owner not excluded", err)
				}
				if current, err := os.ReadFile(path); err != nil || string(current) != string(raw) {
					t.Fatal("lifecycle record changed", err)
				}
				if tc.displace {
					if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
						t.Fatal("replacement journal changed", entries, err)
					}
				}
				if tc.suffix == "stop-intent" {
					if _, err := os.Lstat(base + ".stopped.json"); !os.IsNotExist(err) {
						t.Fatal("failed intent allowed terminal publication", err)
					}
				}
			}
			assertFenced(1)
			for _, id := range []string{stopID, strings.Repeat("f", 32)} {
				if got, err = stop(id); !errors.Is(err, ErrRecoveryRequired) || got.ValidObservation() {
					t.Fatal("redelivered shutdown accepted", err)
				}
				assertFenced(1)
			}
			m.ctx, m.cancel = context.WithCancel(t.Context())
			m.done = make(chan struct{})
			go m.closeOnCancel()
			for range 2 {
				if err = m.Close(); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("close settled unfinished shutdown", err)
				}
				assertFenced(2)
			}
		})
	}
}
