//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A backend can report a real guest exit and still fail its final source
// verification. A successful subsequent process cleanup cannot fill that gap.
type incompleteShutdownBackend struct {
	authorizedShutdownFake
	failure   error
	wrongStop bool
}

func (b *incompleteShutdownBackend) Shutdown(ctx context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	result, err := b.authorizedShutdownFake.Shutdown(ctx, e, record)
	if err != nil {
		return result, err
	}
	if b.wrongStop {
		result.StopOperationID = strings.Repeat("c", 32)
		result.Outcome = "unconfirmed_exit"
		result.AgentEpoch, result.RequestSHA256 = "", ""
		result.GuestAccepted, result.GuestDrained, result.GuestSynced = false, false, false
	} else if b.failure == nil {
		result.ProcessExited = false
	}
	return result, b.failure
}

func TestIncompleteAuthorizedShutdownFencesGenericStop(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		failure, cleanup     error
		wrongStop, closeOnly bool
	}{
		{name: "source deadline", failure: ErrPersistentSourceTimeout},
		{name: "close after deadline", failure: ErrPersistentSourceTimeout, closeOnly: true},
		{name: "wrong stop", wrongStop: true},
		{name: "invalid result"},
		{name: "cleanup uncertain", failure: ErrPersistentSourceTimeout, cleanup: errors.New("cleanup failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := persistentFixture(t)
			initial := historyFixture(t, m, false)
			running := observationFixture()
			running.OperationID, running.CommandSHA256 = testID, initial.CommandSHA256
			running.ProfileSHA256, running.StartedAt = initial.ProfileSHA256, initial.StartedAt
			dir := filepath.Join(m.p.Workspace, "persistent")
			if err := writeExclusive(dir, testID+".started.json", running); err != nil {
				t.Fatal(err)
			}
			lock, err := persistentProfileLock(m.p)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			backend := &incompleteShutdownBackend{failure: tc.failure, wrongStop: tc.wrongStop}
			backend.err = tc.cleanup
			m.active, m.lock, m.session = running, lock, backend
			stopID := strings.Repeat("d", 32)
			_, err = m.StopAuthorized(t.Context(), testID, running.CommandSHA256, stopID)
			if err == nil || (tc.failure != nil && !errors.Is(err, tc.failure)) {
				t.Fatal("lost original failure", err)
			}
			wantStops := 1
			if !tc.closeOnly {
				wantStops++
				got, err := m.Stop(t.Context(), testID)
				if !errors.Is(err, ErrRecoveryRequired) || got.ValidObservation() || backend.stops != 1 {
					t.Fatal("generic cleanup settled failed shutdown", err, backend.stops)
				}
				if tc.cleanup != nil && !errors.Is(err, tc.cleanup) {
					t.Fatal("lost cleanup failure", err)
				}
				if _, err = m.StopAuthorized(t.Context(), testID, running.CommandSHA256, stopID); !errors.Is(err, ErrRecoveryRequired) || backend.calls != 1 {
					t.Fatal("retried uncertain guest shutdown", err, backend.calls)
				}
			}
			// Close must still attempt to fence any child. Retain the session and
			// workspace lock even when the last physical cleanup succeeds.
			backend.err = nil
			m.ctx, m.cancel = context.WithCancel(t.Context())
			m.done = make(chan struct{})
			go m.closeOnCancel()
			if err = m.Close(); !errors.Is(err, ErrRecoveryRequired) || backend.stops != wantStops || m.session != backend || m.lock != lock {
				t.Fatal("close released uncertain ownership", err, backend.stops)
			}
			if other, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
				if other != nil {
					other.Close()
				}
				t.Fatal("workspace no longer locked", err)
			}
			if m.active.State != "running" || m.active.Shutdown != nil || m.active.StoppedAt != nil || m.active.Evidence.CleanupVerified {
				t.Fatal("active record gained a terminal")
			}
			for _, suffix := range []string{"stop-intent", "stopped"} {
				if _, err := os.Lstat(filepath.Join(dir, testID+"."+suffix+".json")); !os.IsNotExist(err) {
					t.Fatal("unexpected lifecycle publication", suffix, err)
				}
			}
			for _, phase := range []string{"intent", "request"} {
				if r := readShutdownRecord(t, m.p.Workspace, testID, phase); r.Phase != phase || r.Evidence.StopOperationID != stopID {
					t.Fatal("lost original shutdown phase", phase)
				}
			}
		})
	}
}

func activeShutdownFixture(t *testing.T) (*PersistentManager, *authorizedShutdownFake) {
	t.Helper()
	m := persistentFixture(t)
	running := observationFixture()
	running.ProfileSHA256 = profileHash(m.p)
	backend := &authorizedShutdownFake{}
	m.active, m.session = running, backend
	dir := filepath.Join(m.p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := persistentProfileLock(m.p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	m.lock = lock
	return m, backend
}

func TestAuthorizedShutdownIntentFailureFencesClose(t *testing.T) {
	for _, kind := range []string{"write", "fsync", "dirfsync"} {
		t.Run(kind, func(t *testing.T) {
			m, backend := activeShutdownFixture(t)
			running, lock := m.active, m.lock
			stopID := strings.Repeat("d", 32)
			label := "exclusive:" + running.OperationID + ".intent.json"
			if kind == "dirfsync" {
				label = "dir:" + persistentShutdownFamily
			}
			fault := errors.New("shutdown intent publication failed")
			durableHook = func(op durableOp) error {
				if op.Kind == kind && op.Label == label && !op.Done {
					return fault
				}
				return nil
			}
			defer func() { durableHook = nil }()
			_, err := m.StopAuthorized(t.Context(), running.OperationID, running.CommandSHA256, stopID)
			durableHook = nil
			if !errors.Is(err, fault) || backend.calls != 0 {
				t.Fatal("intent failure", err, backend.calls)
			}
			if kind == "dirfsync" {
				// The record is already visible despite the failed barrier.
				if r := readShutdownRecord(t, m.p.Workspace, running.OperationID, "intent"); r.Evidence.StopOperationID != stopID {
					t.Fatal("expected original intent")
				}
			}
			m.ctx, m.cancel = context.WithCancel(t.Context())
			m.done = make(chan struct{})
			go m.closeOnCancel()
			if err = m.Close(); !errors.Is(err, ErrRecoveryRequired) || backend.stops != 1 || m.session != backend || m.lock != lock {
				t.Fatal("close released uncertain ownership", err, backend.stops)
			}
			if other, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
				if other != nil {
					other.Close()
				}
				t.Fatal("workspace no longer locked", err)
			}
			for _, suffix := range []string{"stop-intent", "stopped"} {
				if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent", running.OperationID+"."+suffix+".json")); !os.IsNotExist(err) {
					t.Fatal("unexpected lifecycle publication", suffix, err)
				}
			}
		})
	}
}

func TestAuthorizedShutdownPrecheckAllowsValidRetry(t *testing.T) {
	m, backend := activeShutdownFixture(t)
	running := m.active
	stopID := strings.Repeat("d", 32)
	if _, err := m.StopAuthorized(t.Context(), running.OperationID, "", stopID); !errors.Is(err, ErrInvalid) || backend.calls != 0 {
		t.Fatal("precheck", err)
	}
	got, err := m.StopAuthorized(t.Context(), running.OperationID, running.CommandSHA256, stopID)
	if err != nil || !got.ValidObservation() || got.Shutdown == nil || backend.calls != 1 {
		t.Fatal("valid retry refused", err)
	}
}

// Match persistentSession.Shutdown's post-exit path. The guest has replied
// and exited, but the backend's final Stop can still fail verification.
type postExitStopBackend struct{ authorizedShutdownFake }

func (b *postExitStopBackend) Shutdown(ctx context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	result, err := b.authorizedShutdownFake.Shutdown(ctx, e, record)
	if err != nil {
		return result, err
	}
	return result, b.Stop()
}

func TestOriginalShutdownTimeoutHandoff(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"exact", ErrPersistentSourceTimeout},
		{"joined", errors.Join(ErrPersistentSourceTimeout, ErrRecoveryRequired)},
		{"wrapped", errors.Join(ErrPersistentSourceTimeout)},
		{"caller_deadline", context.DeadlineExceeded},
		{"canceled", ErrPersistentSourceTimeout},
		{"success", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := activeShutdownFixture(t)
			m.mu.Lock()
			defer m.mu.Unlock()
			backend := &postExitStopBackend{}
			backend.err = tc.failure
			m.session, m.unfinishedShutdown = backend, true
			intent := shutdownIntentEvidence(shutdownTestEvidence(m.active))
			ownershipMust(t, m.recordShutdown("intent", intent))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "canceled" {
				cancel()
			}
			calls := 0
			result, err := m.shutdownOriginalLocked(ctx, backend, intent, func(source shutdownBackend, proof ShutdownEvidence, failure error) {
				calls++
				if source != backend || failure != ErrPersistentSourceTimeout || !proof.validFor(m.active) || proof.StopOperationID != intent.StopOperationID {
					t.Fatal("wrong backend handoff")
				}
			})
			if err != tc.failure || !result.validFor(m.active) || backend.calls != 1 || backend.stops != 1 ||
				calls > 1 || (calls == 1) != (tc.name == "exact") || !m.unfinishedShutdown || m.active.Shutdown != nil {
				t.Fatal("unexpected shutdown handoff", calls, err)
			}
		})
	}
}

func TestAuthorizedStopRetryAfterPostExitFailure(t *testing.T) {
	m, _ := activeShutdownFixture(t)
	running, lock := m.active, m.lock
	backend := &postExitStopBackend{}
	backend.err = ErrPersistentSourceTimeout
	m.session = backend
	stopID := strings.Repeat("d", 32)
	stop := func(id string) (PersistentStatus, error) {
		return m.StopAuthorized(t.Context(), running.OperationID, running.CommandSHA256, id)
	}
	got, err := stop(stopID)
	if !errors.Is(err, ErrPersistentSourceTimeout) || got.Shutdown != nil || got.StoppedAt != nil || got.Evidence.CleanupVerified || backend.calls != 1 || backend.stops != 1 {
		t.Fatal("expected unresolved post-exit cleanup", err, backend.calls, backend.stops)
	}
	intent := readShutdownRecord(t, m.p.Workspace, running.OperationID, "intent")
	request := readShutdownRecord(t, m.p.Workspace, running.OperationID, "request")
	if intent.Evidence.StopOperationID != stopID || request.Evidence.StopOperationID != stopID || request.Evidence.RequestSHA256 == "" {
		t.Fatal("missing bound shutdown records")
	}

	// A second attempt would now succeed in the backend. Neither an exact
	// delivery retry nor a different grant may reissue the guest request.
	backend.err = nil
	for _, id := range []string{stopID, strings.Repeat("f", 32), stopID} {
		got, err = stop(id)
		if !errors.Is(err, ErrRecoveryRequired) || got.ValidObservation() || backend.calls != 1 || backend.stops != 1 || m.session != backend || m.lock != lock {
			t.Fatal("authorized retry changed unfinished shutdown", err, backend.calls, backend.stops)
		}
	}
	m.ctx, m.cancel = context.WithCancel(t.Context())
	m.done = make(chan struct{})
	go m.closeOnCancel()
	for range 2 {
		if err = m.Close(); !errors.Is(err, ErrRecoveryRequired) || backend.calls != 1 || backend.stops != 2 || m.session != backend || m.lock != lock {
			t.Fatal("close did not preserve uncertain ownership", err, backend.calls, backend.stops)
		}
	}
	if other, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal("workspace no longer locked", err)
	}
	if readShutdownRecord(t, m.p.Workspace, running.OperationID, "intent") != intent || readShutdownRecord(t, m.p.Workspace, running.OperationID, "request") != request {
		t.Fatal("retry or close changed shutdown evidence")
	}
	for _, suffix := range []string{"stop-intent", "stopped"} {
		if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent", running.OperationID+"."+suffix+".json")); !os.IsNotExist(err) {
			t.Fatal("unexpected lifecycle publication", suffix, err)
		}
	}
}
