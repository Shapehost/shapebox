package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
)

// Provision these public pins independently after the original owner append
// and before any journal write. The operator, issuer, reservation signature
// and child cannot supply this second, purpose-specific owner decision.
type writerJournalPins struct {
	occupied, archive upgradeJournalStamp
	client, custodian [32]byte
}

type writerJournalPermit struct {
	pins      writerJournalPins
	signature [ed25519.SignatureSize]byte
}

// Derive the occupied record from the approved empty slot and original
// admission. The new comparison must never replace that admission in custody.
func (p writerJournalPins) slot(v writerIntentTransport) string {
	s, pin := v.scope, v.pin
	if s.intent == (writerIntentPermit{}) || p.occupied.Dev != pin.empty.Dev || p.occupied.Ino != pin.empty.Ino ||
		p.occupied.Changed.Sec <= 0 || p.archive.Dev == 0 || p.archive.Ino == 0 || p.archive.Changed.Sec <= 0 ||
		p.archive.Dev == s.data.DataDevice && p.archive.Ino == s.data.DataInode ||
		p.client == ([32]byte{}) || p.custodian == ([32]byte{}) || p.client == p.custodian ||
		p.client == v.review.input.enrolled || p.custodian == v.review.input.enrolled {
		return ""
	}
	for _, stamp := range []upgradeJournalStamp{pin.dir, pin.file, pin.empty} {
		if p.archive.Dev == stamp.Dev && p.archive.Ino == stamp.Ino {
			return ""
		}
	}
	raw := s.ownerRecord(s.intent.approval.trust, pin.dir, pin.file, pin.empty)
	return (ownerAttempt{stamp: p.occupied, raw: string(raw)}).commitment()
}

// Rehearsal of a first upgrade only. The existing transport binding covers
// both signed writers, owner key separation, exact review, service identity,
// forward deadline and cleanup grace. No stage, retry or rollback selector.
func (p writerJournalPins) message(ctx context.Context, v writerIntentTransport) []byte {
	in, a := v.review.input, v.scope.intent.approval
	if a.prior.Count != 0 || a.head.Count != 1 || len(in.rows) != 1 || len(in.catalog.Releases) != 2 ||
		len(in.catalog.modernSources) != 0 {
		return nil
	}
	binding := v.binding(ctx)
	if binding == "" {
		return nil
	}
	slot := p.slot(v)
	if slot == "" {
		return nil
	}
	raw, err := json.Marshal([]any{v.key, v.expected.digest, binding, slot, p.archive, p.client, p.custodian})
	if err != nil || upgradeReviewExpired(ctx) {
		return nil
	}
	const domain = "shapebox/upgrade-owner-journal-only/v1\x00first-plan-backups-intent-stop\x00"
	return append([]byte(domain), raw...)
}

// Public comparison only. Never read a signature, key, time or mode from
// the peer. Neither the installed ticket nor the probe ticket matches.
func (p writerJournalPermit) ticket(ctx context.Context, v writerIntentTransport) []byte {
	msg := p.pins.message(ctx, v)
	if len(msg) == 0 || !ed25519.Verify(v.key[:], msg, p.signature[:]) || upgradeReviewExpired(ctx) {
		return nil
	}
	const domain = "shapebox/installed-journal-only/v1"
	return []byte(domain + "\n" + hash([]byte(domain+"\x00"+hash(msg)+hash(p.signature[:]))) + "\n")
}

func (p writerJournalPermit) matches(ctx context.Context, v writerIntentTransport, ticket []byte) bool {
	return len(ticket) > 0 && len(ticket) <= 128 && bytes.Equal(ticket, p.ticket(ctx, v))
}

// Parent-side file checks only. These cannot authenticate the permission.
// Compare the pre-publication directory, endpoint and occupied inode with
// the unspent lease. Prepare copies local configuration without dialing.
func (p writerJournalPins) matchesPendingFiles(r writerIntentReservation, v writerIntentTransport, dir *os.File, endpoint UpgradeEndpoint) bool {
	l := r.life
	if l == nil || l.lease == nil || l.lease.owner == nil || v.owner == nil ||
		v.owner.Done() != l.lease.owner.Done() ||
		v.lost != l.lost || !r.holds(l.forward, v) || endpoint.Peer != p.custodian ||
		endpoint.Prepare(map[[32]byte]bool{v.review.input.enrolled: true}) != nil ||
		sha256.Sum256(endpoint.Identity.Certificate[0]) != p.client {
		return false
	}
	slot := p.slot(v)
	a := upgradeIntentArchive{dir: dir, pin: IntentPinClient{Node: l.scope.node, Plan: l.scope.reviewed, Open: endpoint.OpenCustody}}
	stamp, ok := ownerDirectoryStamp(dir)
	if slot == "" || !ok || stamp != p.archive || !a.provisioned(l.scope, l.lease.root) {
		return false
	}
	again, ok := ownerDirectoryStamp(dir)
	if !ok || again != stamp {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lease := l.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return !l.started && !l.running && lease.active == l && lease.attempt.commitment() == slot &&
		lease.intactLocked() && !upgradeReviewExpired(l.forward)
}

// This comparison consumes nothing and returns no continuation. A future
// one-shot launcher must also claim the lifetime before touching any files.
func (p writerJournalPermit) compare(r writerIntentReservation, v writerIntentTransport, dir *os.File, endpoint UpgradeEndpoint) error {
	if r.life == nil {
		return ErrRecoveryRequired
	}
	l := r.life
	binding := v.binding(l.forward)
	ticket := p.ticket(l.forward, v)
	if binding == "" || len(ticket) == 0 || !p.pins.matchesPendingFiles(r, v, dir, endpoint) ||
		l.intact(l.forward) != nil || !v.intact(l.forward, binding) || l.intact(l.forward) != nil ||
		!p.pins.matchesPendingFiles(r, v, dir, endpoint) || !p.matches(l.forward, v, ticket) {
		return ErrRecoveryRequired
	}
	return nil
}
