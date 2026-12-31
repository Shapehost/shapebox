package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// The independent owner selects its own retained commitment. Fetch gets
// only a fresh challenge. The closing proof binds both nonces in order.
type writerIntentChallenge struct {
	previous, nonce [32]byte
}

func (q writerIntentChallenge) message(c writerIntentCommitment) []byte {
	msg := []byte("shapebox/upgrade-writer-intent-open/v1\x00")
	if q.previous != ([32]byte{}) {
		msg = append([]byte("shapebox/upgrade-writer-intent-close/v1\x00"), q.previous[:]...)
	}
	msg = append(msg, q.nonce[:]...)
	return append(msg, c.digest...)
}

type writerIntentWitness struct {
	key   ed25519.PublicKey
	fetch func(context.Context, writerIntentChallenge) (writerIntentCommitment, []byte, error)
}

// Bracket a read-only comparison. The caller retains the original owner
// lifetime through cleanup, closes lost on any gap and performs the last
// local checks after return. All callbacks must honor the review context.
// No result from inspect may be used if the second challenge fails.
func (w writerIntentWitness) check(ctx, owner context.Context, lost <-chan struct{}, expected writerIntentCommitment, a writerIntentApproval, in installedObservationInput, inspect func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || upgradeReviewExpired(owner) || lost == nil || inspect == nil || w.fetch == nil ||
		len(w.key) != ed25519.PublicKeySize || expected.digest == "" || expected != a.commitment() ||
		in.protected == nil || in.stages != nil || len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes ||
		in.prior != a.prior || len(in.rows) == 0 || len(in.rows) != a.head.Count {
		return ErrRecoveryRequired
	}
	until, ok := owner.Deadline()
	if !ok || until.Before(a.forward.Add(upgradeCleanupGrace)) || !time.Now().Before(a.forward) {
		return ErrRecoveryRequired
	}
	end := time.Now().Add(30 * time.Second)
	if a.forward.Before(end) {
		end = a.forward
	}
	step, cancel := context.WithDeadline(ctx, end)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-step.Done():
		case <-owner.Done():
			cancel()
		case <-lost:
			cancel()
		}
	}()
	defer func() { cancel(); <-done }()
	live := func() bool {
		select {
		case <-lost:
			return false
		default:
			return !upgradeReviewExpired(step) && !upgradeReviewExpired(owner) && time.Now().Before(a.forward)
		}
	}

	// Check the complete release catalog, both witnesses and all active
	// and retired execution keys before calling even the first guard.
	pub := [ed25519.PublicKeySize]byte(w.key)
	roles := upgradeCurrentResponder{catalog: in.catalog, issuer: in.witness.Key}
	if !live() || !roles.independent(step) || bytes.Equal(roles.issuer, pub[:]) {
		return ErrRecoveryRequired
	}
	roles.issuer = pub[:]
	ca := hash(in.ca)
	if !roles.independent(step) || in.trustDigest(ca) != a.trust || hash([]byte(in.rows[len(in.rows)-1])) != a.head.SHA256 {
		return ErrRecoveryRequired
	}
	// Retain the verifier key by value. Any mutation of the borrowed
	// public pins during a callback also invalidates this comparison.
	intact := func() bool {
		return live() && bytes.Equal(w.key, pub[:]) && in.trustDigest(ca) == a.trust && live()
	}
	guard := func() bool { return intact() && in.protected(step) == nil && intact() }
	var previous [32]byte
	challenge := func() bool {
		q := writerIntentChallenge{previous: previous}
		rand.Read(q.nonce[:])
		if q.nonce == ([32]byte{}) || q.nonce == previous || !guard() {
			return false
		}
		got, sig, err := w.fetch(step, q)
		if err != nil || got != expected || len(sig) != ed25519.SignatureSize {
			return false
		}
		if !ed25519.Verify(pub[:], q.message(expected), sig) || !guard() {
			return false
		}
		previous = q.nonce
		return true
	}
	if !challenge() || inspect(step) != nil || !challenge() {
		return ErrRecoveryRequired
	}
	return nil
}
