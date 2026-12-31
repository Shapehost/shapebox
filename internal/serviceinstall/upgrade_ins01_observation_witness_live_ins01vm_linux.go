//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// Only nonce accounting, key use and retirement share a lock. A blocked
// SQL read or supervisor callback must not prevent revocation or cleanup.
func (a *ins01LaunchAuthorities) liveLocked(step context.Context) bool {
	now := time.Now()
	return !a.lost && !a.closed && !upgradeReviewExpired(a.life) && !upgradeReviewExpired(step) &&
		!now.Before(a.start) && now.Before(a.until)
}

func (a *ins01LaunchAuthorities) live(step context.Context) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.liveLocked(step)
}

func (a *ins01LaunchAuthorities) eraseLocked() {
	clear(a.inventoryKey)
	clear(a.issuerKey)
	a.inventoryKey, a.issuerKey = nil, nil
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *ins01LaunchAuthorities) fail() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lost = true
	a.eraseLocked()
	return ErrRecoveryRequired
}

func (a *ins01LaunchAuthorities) close() error {
	if a == nil {
		return ErrRecoveryRequired
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ok := a.liveLocked(a.life)
	a.closed = true
	a.eraseLocked()
	clear(a.seen)
	if !ok {
		return ErrRecoveryRequired
	}
	return nil
}

func (a *ins01LaunchAuthorities) protected(step context.Context) bool {
	return a.live(step) && a.in.protected != nil && a.in.protected(step) == nil && a.live(step)
}

func (a *ins01LaunchAuthorities) refresh(step context.Context) bool {
	if !a.protected(step) || a.read == nil {
		return false
	}
	rows, err := a.read(step)
	return err == nil && len(rows) == 1 && rows[0] == a.in.rows[0] && a.protected(step)
}

// Challenges from installer, observer and operator share one set across
// both roles. Count a nonce as used before any potentially blocking call.
func (a *ins01LaunchAuthorities) step(ctx context.Context, node string, nonce [32]byte) (context.Context, func(), bool) {
	a.mu.Lock()
	ok := a.liveLocked(ctx) && node == a.in.catalog.NodeID && nonce != ([32]byte{}) && !a.seen[nonce]
	if ok {
		a.seen[nonce] = true
	} else {
		a.lost = true
	}
	a.mu.Unlock()
	if !ok {
		return nil, nil, false
	}
	until, _ := a.life.Deadline()
	step, cancel := context.WithDeadline(ctx, until)
	stop := context.AfterFunc(a.life, cancel)
	return step, func() { stop(); cancel() }, true
}

func (a *ins01LaunchAuthorities) inventory(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	step, done, ok := a.step(ctx, node, nonce)
	if !ok {
		return zero, a.fail()
	}
	defer done()
	if !a.protected(step) {
		return zero, a.fail()
	}
	r := upgradeCurrentReply{Envelope: a.envelope, Proofs: []string{}}
	msg := upgradeCurrentMessage(nonce, "", r.digest())
	a.mu.Lock()
	if a.liveLocked(step) && len(a.inventoryKey) == ed25519.PrivateKeySize {
		r.Signature = ed25519.Sign(a.inventoryKey, msg)
	}
	a.mu.Unlock()
	if !ed25519.Verify(a.inventoryPublic, msg, r.Signature) || !a.protected(step) {
		return zero, a.fail()
	}
	return r, nil
}

func (a *ins01LaunchAuthorities) issuerWitness() upgradeIssuerWitness {
	return upgradeIssuerWitness{Key: bytes.Clone(a.issuerPublic), Fetch: a.issuer}
}

func (a *ins01LaunchAuthorities) issuer(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
	var zero upgradeIssuerHead
	if install != a.report.InstallSHA256 {
		return zero, nil, a.fail()
	}
	step, done, ok := a.step(ctx, node, nonce)
	if !ok {
		return zero, nil, a.fail()
	}
	defer done()
	if !a.refresh(step) {
		return zero, nil, a.fail()
	}
	msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
	msg = append(msg, a.statement...)
	var sig []byte
	a.mu.Lock()
	if a.liveLocked(step) && len(a.issuerKey) == ed25519.PrivateKeySize {
		sig = ed25519.Sign(a.issuerKey, msg)
	}
	a.mu.Unlock()
	if !ed25519.Verify(a.issuerPublic, msg, sig) || !a.refresh(step) {
		return zero, nil, a.fail()
	}
	return upgradeIssuerHead{a.report.Sequence, a.report.HeadSHA256}, sig, nil
}

// Give the heartbeat observer the same independently challenged SQL
// authority, including the exact execution key and canonical byte count.
func (a *ins01LaunchAuthorities) head(ctx context.Context) (machines.UpgradeIssuerHead, error) {
	var zero machines.UpgradeIssuerHead
	if a == nil {
		return zero, ErrRecoveryRequired
	}
	h, err := a.issuerWitness().current(ctx, a.in.catalog.NodeID, a.report.InstallSHA256, hash([]byte(a.in.catalog.Initial.RuntimeTrust)))
	if err != nil || h.Count != 1 || h.SHA256 != a.report.HeadSHA256 || !a.live(ctx) {
		return zero, a.fail()
	}
	return a.report, nil
}
