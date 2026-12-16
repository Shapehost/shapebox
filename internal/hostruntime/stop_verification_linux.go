package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Offline authority gate only. No runtime path retains or dispatches it.
// The session owns one slot, including after a failed or expired attempt.
// Never reconstruct it from a journal, an approval or a replayed request.
type stopVerificationAttempt struct {
	manager *PersistentManager
	session *persistentSession
	lock    *os.File
	request executiongrant.StopVerificationRequest
	created time.Time
	spent   bool
}

func (s *persistentSession) verificationOwner(m *PersistentManager) bool {
	return s != nil && m != nil && m.session == s && m.unfinishedShutdown && !m.closed && m.ctx != nil && m.ctx.Err() == nil &&
		m.lock != nil && m.lock.Fd() != ^uintptr(0) && m.active.State == "running" && m.active.Shutdown == nil && m.active.ValidObservation() &&
		m.active.OperationID == s.id && m.active.CommandSHA256 == s.ownership.CommandSHA256 && m.active.GuestBootID == s.evidence.GuestBootID &&
		s.exitRequested && s.processExited && s.processWaitErr == nil && !s.forceSignalRequested && !s.stopped &&
		s.pidfd < 0 && s.jailfd >= 0 && !s.netCreated && !s.cgOwned && s.checkpointExit == nil
}

// The only possible caller is the original Shutdown return under m.mu,
// after its journal, exit, cleanup and disk sync barriers. Never pass an
// error recovered through errors.Is, which could hide another failure.
func (s *persistentSession) challengeStopVerificationLocked(m *PersistentManager, node, generation, stop string, result ShutdownEvidence, failure error) (executiongrant.StopVerificationRequest, error) {
	var zero executiongrant.StopVerificationRequest
	if failure != ErrPersistentSourceTimeout || !s.verificationOwner(m) || s.verification != nil ||
		result.StopOperationID != stop || result.Outcome != "guest_shutdown_observed" || !result.validFor(m.active) {
		return zero, ErrRecoveryRequired
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	r := executiongrant.StopVerificationRequest{
		NodeID: node, NodeGenerationSHA256: generation, OperationID: s.id, CommandSHA256: s.ownership.CommandSHA256,
		StopOperationID: stop, ShutdownRequestSHA256: result.RequestSHA256, Challenge: hex.EncodeToString(nonce[:]),
	}
	if !r.Valid() {
		return zero, ErrRecoveryRequired
	}
	s.verification = &stopVerificationAttempt{manager: m, session: s, lock: m.lock, request: r, created: time.Now()}
	return r, nil
}

// Spend before any verification I/O. Re-signing the same challenge cannot
// extend its local deadline. This never runs Stop, clears the shutdown
// fence, or publishes a terminal. Physical revalidation remains separate.
func (m *PersistentManager) spendStopVerificationLocked(ctx context.Context, public string, a executiongrant.StopVerificationApproval) (time.Time, error) {
	s, ok := m.session.(*persistentSession)
	if !ok || !s.verificationOwner(m) || ctx == nil || ctx.Err() != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	slot := s.verification
	now := time.Now()
	if slot == nil || slot.spent || slot.manager != m || slot.session != s || slot.lock != m.lock ||
		!now.Before(slot.created.Add(executiongrant.MaxLifetime)) || a.IssuedAt.Before(slot.created) ||
		executiongrant.VerifyStopVerification(public, a, slot.request, now) != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	slot.spent = true
	deadline := slot.created.Add(executiongrant.MaxLifetime)
	if a.ExpiresAt.Before(deadline) {
		deadline = a.ExpiresAt
	}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if ctx.Err() != nil || m.ctx.Err() != nil || !time.Now().Before(deadline) {
		return time.Time{}, ErrRecoveryRequired
	}
	return deadline, nil
}
