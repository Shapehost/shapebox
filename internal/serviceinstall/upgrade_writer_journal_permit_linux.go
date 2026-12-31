package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
)

// The operator provisions the publisher and recovery channels separately.
// Prepare copies the public material before either role can dial. Both
// signers must stay stable for the lifetime of the comparison.
type writerJournalChannels struct {
	publisher, recovery UpgradeEndpoint
}

func (c writerJournalChannels) prepare(enrolled [32]byte, occupied, archive upgradeJournalStamp) (writerJournalChannels, writerJournalPins, bool) {
	reserved := map[[32]byte]bool{enrolled: true}
	if enrolled == ([32]byte{}) || c.publisher.Prepare(reserved) != nil || c.recovery.Prepare(reserved) != nil ||
		bytes.Equal(c.publisher.Identity.Leaf.RawSubjectPublicKeyInfo, c.recovery.Identity.Leaf.RawSubjectPublicKeyInfo) {
		return writerJournalChannels{}, writerJournalPins{}, false
	}
	return c, writerJournalPins{
		occupied: occupied, archive: archive,
		client: sha256.Sum256(c.publisher.Identity.Leaf.Raw), custodian: c.publisher.Peer,
		reader: sha256.Sum256(c.recovery.Identity.Leaf.Raw), readCustodian: c.recovery.Peer,
	}, true
}

// Provision these public pins independently after the original owner append
// and before any journal write. The operator, issuer, reservation signature
// and child cannot supply this second, purpose-specific owner decision.
type writerJournalPins struct {
	occupied, archive     upgradeJournalStamp
	client, custodian     [32]byte
	reader, readCustodian [32]byte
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
		p.archive.Dev == s.data.DataDevice && p.archive.Ino == s.data.DataInode || v.review.input.enrolled == ([32]byte{}) {
		return ""
	}
	seen := map[[32]byte]bool{v.review.input.enrolled: true}
	for _, role := range [][32]byte{p.client, p.custodian, p.reader, p.readCustodian} {
		if role == ([32]byte{}) || seen[role] {
			return ""
		}
		seen[role] = true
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
	msg, _ := p.boundMessage(ctx, v)
	return msg
}

// Return the exact binding embedded in these bytes. Never accept a binding
// from the caller or reuse it across two observations.
func (p writerJournalPins) boundMessage(ctx context.Context, v writerIntentTransport) ([]byte, string) {
	in, a := v.review.input, v.scope.intent.approval
	if a.prior.Count != 0 || a.head.Count != 1 || len(in.rows) != 1 || len(in.catalog.Releases) != 2 ||
		len(in.catalog.modernSources) != 0 {
		return nil, ""
	}
	binding := v.binding(ctx)
	if binding == "" {
		return nil, ""
	}
	slot := p.slot(v)
	if slot == "" {
		return nil, ""
	}
	raw, err := json.Marshal([]any{v.key, v.expected.digest, binding, slot, p.archive, p.client, p.custodian, p.reader, p.readCustodian})
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ""
	}
	const domain = "shapebox/upgrade-owner-journal-only/v2\x00first-plan-backups-intent-stop\x00"
	return append([]byte(domain), raw...), binding
}

// Public comparison only. Never read a signature, key, time or mode from
// the peer. Neither the installed ticket nor the probe ticket matches.
func (p writerJournalPermit) ticket(ctx context.Context, v writerIntentTransport) []byte {
	ticket, _ := p.boundTicket(ctx, v)
	return ticket
}

func (p writerJournalPermit) boundTicket(ctx context.Context, v writerIntentTransport) ([]byte, string) {
	msg, binding := p.pins.boundMessage(ctx, v)
	if len(msg) == 0 || !ed25519.Verify(v.key[:], msg, p.signature[:]) || upgradeReviewExpired(ctx) {
		return nil, ""
	}
	const domain = "shapebox/installed-journal-only/v2"
	return []byte(domain + "\n" + hash([]byte(domain+"\x00"+hash(msg)+hash(p.signature[:]))) + "\n"), binding
}

func (p writerJournalPermit) matches(ctx context.Context, v writerIntentTransport, ticket []byte) bool {
	return p.matchedBinding(ctx, v, ticket) != ""
}

// The journal decision signs a fresh transport binding. Only return it
// after both the signature and the bounded comparison ticket match.
func (p writerJournalPermit) matchedBinding(ctx context.Context, v writerIntentTransport, ticket []byte) string {
	if len(ticket) == 0 || len(ticket) > 128 {
		return ""
	}
	want, binding := p.boundTicket(ctx, v)
	if !bytes.Equal(ticket, want) {
		return ""
	}
	return binding
}

// Check the pre-publication files and local endpoint identities without
// dialing. The caller must separately authenticate the decision and check
// the returned commitment against the lease under the lifetime lock.
func (p writerJournalPins) checkedSlot(r writerIntentReservation, v writerIntentTransport, dir *os.File, channels writerJournalChannels) string {
	l := r.life
	if l == nil || l.lease == nil || l.lease.owner == nil || v.owner == nil ||
		v.owner.Done() != l.lease.owner.Done() ||
		v.lost != l.lost || !r.holds(l.forward, v) {
		return ""
	}
	prepared, actual, ok := channels.prepare(v.review.input.enrolled, p.occupied, p.archive)
	if !ok || actual != p {
		return ""
	}
	slot := p.slot(v)
	a := upgradeIntentArchive{dir: dir, pin: IntentPinClient{Node: l.scope.node, Plan: l.scope.reviewed, Open: prepared.publisher.OpenCustody}}
	stamp, ok := ownerDirectoryStamp(dir)
	if slot == "" || !ok || stamp != p.archive || !a.provisioned(l.scope, l.lease.root) {
		return ""
	}
	again, ok := ownerDirectoryStamp(dir)
	if !ok || again != stamp {
		return ""
	}
	return slot
}

func (p writerJournalPins) matchesPendingFiles(r writerIntentReservation, v writerIntentTransport, dir *os.File, channels writerJournalChannels) bool {
	slot := p.checkedSlot(r, v, dir, channels)
	if slot == "" {
		return false
	}
	l := r.life
	l.mu.Lock()
	defer l.mu.Unlock()
	lease := l.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return !l.started && !l.running && lease.active == l && lease.attempt.commitment() == slot &&
		lease.intactLocked() && !upgradeReviewExpired(l.forward)
}

// This comparison consumes nothing and returns no continuation. A separate
// claim must revalidate the decision and consume the lifetime itself.
func (p writerJournalPermit) compare(r writerIntentReservation, v writerIntentTransport, dir *os.File, channels writerJournalChannels) error {
	if r.life == nil {
		return ErrRecoveryRequired
	}
	l := r.life
	binding := v.binding(l.forward)
	ticket := p.ticket(l.forward, v)
	if binding == "" || len(ticket) == 0 || !p.pins.matchesPendingFiles(r, v, dir, channels) ||
		l.intact(l.forward) != nil || !v.intact(l.forward, binding) || l.intact(l.forward) != nil ||
		!p.pins.matchesPendingFiles(r, v, dir, channels) || !p.matches(l.forward, v, ticket) {
		return ErrRecoveryRequired
	}
	return nil
}
