package hostruntime

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestStopVerificationOneSession(t *testing.T) {
	raw, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := os.CreateTemp(t.TempDir(), "lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	running := observationFixture()
	s := &persistentSession{id: running.OperationID, pidfd: -1, jailfd: int(lock.Fd()), processExited: true, exitRequested: true, evidence: running.Evidence}
	s.ownership.CommandSHA256 = running.CommandSHA256
	m := &PersistentManager{active: running, session: s, ctx: t.Context(), lock: lock, unfinishedShutdown: true}
	stop := strings.Repeat("d", 32)
	original := &authorizedShutdownFake{}
	proof, err := original.Shutdown(t.Context(), ShutdownEvidence{Version: 1, StartOperationID: s.id, StartCommandSHA256: running.CommandSHA256, GuestBootID: running.GuestBootID, StopOperationID: stop}, func(string, ShutdownEvidence) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	generation := strings.Repeat("f", 64)
	challenge := func(result ShutdownEvidence, failure error) (executiongrant.StopVerificationRequest, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return s.challengeStopVerificationLocked(m, "node", generation, stop, result, failure)
	}
	for _, err := range []error{nil, context.DeadlineExceeded, errors.Join(ErrPersistentSourceTimeout, errors.New("journal"))} {
		if _, e := challenge(proof, err); e == nil {
			t.Fatal("not a sole verification timeout")
		}
	}
	bad := proof
	bad.GuestSynced = false
	if _, e := challenge(bad, ErrPersistentSourceTimeout); e == nil {
		t.Fatal("missing guest sync")
	}
	r, err := challenge(proof, ErrPersistentSourceTimeout)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(r executiongrant.StopVerificationRequest, now time.Time) executiongrant.StopVerificationApproval {
		t.Helper()
		a, err := signer.SignStopVerification(r, now)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	deadline := time.Now().Add(20 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	spend := func(a executiongrant.StopVerificationApproval) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		expire, err := m.spendStopVerificationLocked(ctx, signer.PublicKey(), a)
		if err == nil && !expire.Equal(deadline) {
			t.Error("wrong cutoff")
		}
		return err == nil
	}
	if spend(sign(r, s.verification.created.Add(-time.Nanosecond))) {
		t.Fatal("preissued retry")
	}
	wrong := r
	wrong.Challenge = strings.Repeat("e", 64)
	if spend(sign(wrong, time.Now())) {
		t.Fatal("other session challenge")
	}
	a := sign(r, time.Now())
	replacement := *s
	m.session = &replacement
	if spend(a) {
		t.Fatal("replacement session")
	}
	m.session = s
	s.forceSignalRequested = true
	if spend(a) {
		t.Fatal("forced exit")
	}
	s.forceSignalRequested = false
	t.Run("cleanup retires slot", func(t *testing.T) {
		// Isolate another session so the race below retains its original slot.
		other := *s
		other.verification = &stopVerificationAttempt{}
		other.stopped = true
		if err := other.Stop(); err != nil || !other.verification.spent {
			t.Fatal("cleanup left attempt available", err)
		}
	})
	answers := make(chan bool, 16)
	for i := 0; i < cap(answers); i++ {
		go func() { answers <- spend(a) }()
	}
	successes := 0
	for i := 0; i < cap(answers); i++ {
		if <-answers {
			successes++
		}
	}
	if successes != 1 || spend(sign(r, time.Now())) {
		t.Fatal("expected one slot across all approvals", successes)
	}
	if _, err := challenge(proof, ErrPersistentSourceTimeout); err == nil {
		t.Fatal("replaced spent challenge")
	}
	if _, err := m.StopAuthorized(ctx, s.id, r.CommandSHA256, stop); err != ErrRecoveryRequired || original.calls != 1 || m.active.State != "running" || !m.unfinishedShutdown {
		t.Fatal("changed original fence", err)
	}
}
