package hostruntime

import (
	"crypto/sha256"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Private comparison only. The caller retains m.mu and the workspace lock
// throughout. Never construct an attempt from these observations.
type stopVerificationPin struct {
	attempt  *stopVerificationAttempt
	manager  *PersistentManager
	session  *persistentSession
	lock     *os.File
	request  executiongrant.StopVerificationRequest
	binding  [sha256.Size]byte
	created  time.Time
	spent    bool
	owner    *stopOwnerPin
	journals *stopJournalPin
	launch   stopLaunchPin
}

func (p *stopVerificationPin) currentLocked() bool {
	if p == nil || p.attempt == nil {
		return false
	}
	a := p.attempt
	return a.manager == p.manager && a.session == p.session && a.lock == p.lock &&
		a.request == p.request && a.binding == p.binding && a.created == p.created && a.spent == p.spent &&
		p.session.verificationOwner(p.manager) && p.session.verification == a && p.manager.lock == p.lock
}

// Bracket blocking journal reads and syncs with observations of the same
// prepared pair. A journal match alone cannot establish disk continuity.
func (a *stopVerificationAttempt) pinBindingLocked() (*stopVerificationPin, error) {
	if a == nil || !a.request.Valid() || a.created.IsZero() {
		return nil, ErrRecoveryRequired
	}
	p := &stopVerificationPin{attempt: a, manager: a.manager, session: a.session, lock: a.lock,
		request: a.request, binding: a.binding, created: a.created, spent: a.spent}
	var err error
	p.owner, err = a.pinOwnerLocked()
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	p.launch, err = p.readLaunchLocked()
	if err != nil || !p.launchMatchesLocked() {
		return nil, ErrRecoveryRequired
	}
	p.journals, err = a.pinJournalsLocked()
	if err != nil || !inventorySameStat(p.owner.workspace, p.journals.root) ||
		!p.recheckLaunchLocked() || p.owner.recheckLocked() != nil || !p.currentLocked() {
		return nil, ErrRecoveryRequired
	}
	return p, nil
}

func (p *stopVerificationPin) recheckLocked() error {
	if !p.currentLocked() || p.owner == nil || p.journals == nil ||
		p.owner.attempt != p.attempt || p.journals.attempt != p.attempt ||
		p.owner.recheckLocked() != nil || !p.recheckLaunchLocked() || p.journals.recheckLocked() != nil ||
		!p.recheckLaunchLocked() || p.owner.recheckLocked() != nil || !p.currentLocked() {
		return ErrRecoveryRequired
	}
	return nil
}
