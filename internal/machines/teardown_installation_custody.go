package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const coldSuccessorDomain = "shapebox/teardown-cold-successor-custody/v1\x00"

// Provision this reader independently of the issuer, witness and both
// administrators. Only a fresh nonce crosses to the custodian.
type coldSuccessorCustody struct {
	key   [32]byte
	fetch func(context.Context, [32]byte) (teardownAssignmentAnchor, []byte, error)
}

func coldSuccessorKeys(p teardownExportPins, key, witness [32]byte) bool {
	s := p.Scope.Schema
	if key == [32]byte{} || witness == [32]byte{} || key == witness ||
		len(s) > 63 || !utf8.ValidString(s) || strings.ContainsRune(s, 0) || !p.valid() {
		return false
	}
	for _, role := range [][32]byte{p.Scope.Key, p.Keys[0], p.Keys[1]} {
		if role == key || role == witness {
			return false
		}
	}
	return true
}

func (c coldSuccessorCustody) validFor(p teardownExportPins, witness [32]byte) bool {
	return c.fetch != nil && coldSuccessorKeys(p, c.key, witness)
}

// Bind the exact installation, enrollment, predecessor and ordered approver
// keys in addition to the signed export fields. The custody signature cannot
// serve as a paired revalidation response.
func coldSuccessorMessage(p teardownExportPins, observation teardownproof.PairedRevalidation, key, witness, nonce [32]byte) ([]byte, error) {
	s := p.Scope
	if !coldSuccessorKeys(p, key, witness) || !exactColdSuccessor(p.Tip, observation.Successor) ||
		observation.Actor != s.Actor || observation.SecondAdmin != p.SecondAdmin ||
		observation.Challenge != s.Challenge || observation.Snapshot != s.Snapshot ||
		observation.QualificationChallengeID != s.QualificationChallengeID || observation.InventoryKey != s.Key {
		return nil, ErrConflict
	}
	// Message checks the node, installation plan and generation against
	// the successor, which must have the same scope as the predecessor.
	body, err := observation.Message(nonce)
	if err != nil {
		return nil, ErrConflict
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, ErrConflict
	}
	pin := sha256.Sum256(raw)
	msg := append([]byte(coldSuccessorDomain), key[:]...)
	msg = append(msg, witness[:]...)
	msg = append(msg, pin[:]...)
	return append(msg, body...), nil
}

func (c coldSuccessorCustody) resolve(ctx context.Context, approved *approvedTeardownExport, witness [32]byte) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	if !pairedCustodyLive(ctx) || approved == nil || !c.validFor(approved.pins, witness) {
		return zero, ErrConflict
	}
	// Snapshot the verified fields before calling the external reader.
	a := *approved
	live := func() bool {
		return teardownExportLive(ctx, a.issued, a.expires, time.Now().Unix())
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == [32]byte{} || !live() {
		return zero, ErrConflict
	}
	head, sig, err := c.fetch(ctx, nonce)
	if err != nil || len(sig) != ed25519.SignatureSize || !live() {
		return zero, ErrConflict
	}
	message, err := coldSuccessorMessage(a.pins, a.pairedObservation(head), c.key, witness, nonce)
	if err != nil || !ed25519.Verify(c.key[:], message, sig) || !live() || *approved != a {
		return zero, ErrConflict
	}
	return head, nil
}

// Observe reads the independently retained committed disclosure. The issuer
// must never supply the proposed successor or choose the signing key.
type coldSuccessorCustodian struct {
	key, witness [32]byte
	observe      func(context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error)
	sign         teardownReviewSigner
}

func (c coldSuccessorCustodian) reply(ctx context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero teardownAssignmentAnchor
	if !pairedCustodyLive(ctx) || nonce == [32]byte{} || c.observe == nil || c.sign == nil ||
		c.key == [32]byte{} || c.witness == [32]byte{} || c.key == c.witness {
		return zero, nil, ErrConflict
	}
	p, first, err := c.observe(ctx)
	live := func() bool {
		return teardownExportLive(ctx, first.IssuedAt, first.ExpiresAt, time.Now().Unix())
	}
	if err != nil || !live() {
		return zero, nil, ErrConflict
	}
	message, err := coldSuccessorMessage(p, first, c.key, c.witness, nonce)
	if err != nil || !live() {
		return zero, nil, ErrConflict
	}
	sig, err := c.sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || !live() {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(c.key[:], message, sig) || !live() {
		return zero, nil, ErrConflict
	}
	again, last, err := c.observe(ctx)
	if err != nil || again != p || last != first || !live() {
		return zero, nil, ErrConflict
	}
	return first.Successor, sig, nil
}
