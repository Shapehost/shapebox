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

func stopVerificationFixture(t *testing.T) (*PersistentManager, *persistentSession, *executiongrant.Signer) {
	t.Helper()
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
	t.Cleanup(func() { lock.Close() })
	running := observationFixture()
	s := &persistentSession{id: running.OperationID, pidfd: -1, jailfd: int(lock.Fd()), processExited: true, exitRequested: true, evidence: running.Evidence}
	s.ownership.CommandSHA256 = running.CommandSHA256
	m := &PersistentManager{active: running, session: s, ctx: t.Context(), lock: lock, unfinishedShutdown: true}
	return m, s, signer
}

func TestStopVerificationOneSession(t *testing.T) {
	m, s, signer := stopVerificationFixture(t)
	running := m.active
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

func TestStopVerificationRetainsOriginalEvidence(t *testing.T) {
	for _, name := range []string{"absent", "paired", "timestamp", "profile", "changed_root", "added_pair", "lost_pair", "wrong_request", "wrong_stop", "unencodable"} {
		t.Run(name, func(t *testing.T) {
			m, s, signer := stopVerificationFixture(t)
			m.mu.Lock()
			defer m.mu.Unlock()
			root, err := offlineExt4Superblock(cleanSuperblockFixture(), 16<<20)
			if err != nil {
				t.Fatal(err)
			}
			data := root
			data.UUID = strings.Repeat("f", 32)
			proof := shutdownTestEvidence(m.active)
			paired := name != "absent" && name != "added_pair"
			if paired {
				proof.RootFilesystem, proof.DataFilesystem = &root, &data
			}
			if name == "unencodable" {
				m.active.StartedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			r, err := s.challengeStopVerificationLocked(m, "node", strings.Repeat("f", 64), proof.StopOperationID, proof, ErrPersistentSourceTimeout)
			if name == "unencodable" {
				if err != ErrRecoveryRequired || s.verification != nil {
					t.Fatal("captured an unencodable observation", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			slot := s.verification
			oldRoot, oldData := root, data
			*proof.ExitCode = 1
			root, data = FilesystemCleanEvidence{}, FilesystemCleanEvidence{}
			if *slot.proof.ExitCode != 0 || (paired && (*slot.proof.RootFilesystem != oldRoot || *slot.proof.DataFilesystem != oldData)) ||
				(!paired && (slot.proof.RootFilesystem != nil || slot.proof.DataFilesystem != nil)) {
				t.Fatal("retained shutdown changed with caller")
			}
			switch name {
			case "timestamp":
				m.active.StartedAt = m.active.StartedAt.Add(time.Nanosecond)
			case "profile":
				m.active.ProfileSHA256 = strings.Repeat("f", 64)
			case "changed_root":
				slot.proof.RootFilesystem.SuperblockSHA256 = strings.Repeat("a", 64)
			case "added_pair":
				slot.proof.RootFilesystem, slot.proof.DataFilesystem = &oldRoot, &oldData
			case "lost_pair":
				slot.proof.RootFilesystem, slot.proof.DataFilesystem = nil, nil
			case "wrong_request":
				r.ShutdownRequestSHA256 = strings.Repeat("b", 64)
				slot.request = r
			case "wrong_stop":
				r.StopOperationID = strings.Repeat("f", 32)
				slot.request = r
			}
			if !m.active.ValidObservation() || !slot.proof.validFor(m.active) {
				t.Fatal("expected individually valid evidence")
			}
			a, err := signer.SignStopVerification(r, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			deadline, err := m.spendStopVerificationLocked(t.Context(), signer.PublicKey(), a)
			if name == "absent" || name == "paired" {
				if err != nil || !slot.spent || deadline.IsZero() {
					t.Fatal("refused original evidence", err)
				}
			} else if err != ErrRecoveryRequired || slot.spent || !deadline.IsZero() {
				t.Fatal("accepted changed evidence", err)
			}
			if !m.unfinishedShutdown || m.active.State != "running" || m.active.Shutdown != nil {
				t.Fatal("shutdown fence changed")
			}
		})
	}
}
