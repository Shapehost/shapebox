package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const (
	pairedIssuerAnchorDomain  = "shapebox/teardown-paired-issuer-anchor/v1\x00"
	maxPairedIssuerAnchorSize = 16384
)

// The issuer retains the digest of this file separately from all four
// private files. Recovery still needs fresh witness and administrator checks.
type pairedIssuerAnchor struct {
	Pins                                                        teardownExportPins
	Expected                                                    teardownproof.PairedRevalidation
	RecordPin, ReferencePin, LockedReview, Witness, ResponseKey [32]byte
}

func (a pairedIssuerAnchor) encode() ([]byte, [32]byte, error) {
	var zero [32]byte
	p, r := a.Pins, a.Expected
	s := p.Scope
	if !p.valid() || len(s.Schema) > maxPairedIssuerAnchorSize || !utf8.ValidString(s.Schema) || strings.ContainsRune(s.Schema, 0) ||
		a.RecordPin == zero || a.ReferencePin == zero || a.LockedReview == zero ||
		a.Witness == zero || a.ResponseKey == zero || a.Witness == a.ResponseKey ||
		r.Actor != s.Actor || r.SecondAdmin != p.SecondAdmin || r.NodeID != s.NodeID ||
		r.InstallPlanSHA256 != s.InstallPlanSHA256 || r.GenerationSHA256 != s.GenerationSHA256 ||
		r.Challenge != s.Challenge || r.QualificationChallengeID != s.QualificationChallengeID ||
		r.Snapshot != s.Snapshot || r.InventoryKey != s.Key || r.Successor.Seq != p.Tip.Seq+1 {
		return nil, zero, ErrConflict
	}
	for _, key := range [][32]byte{s.Key, p.Keys[0], p.Keys[1]} {
		if key == a.Witness || key == a.ResponseKey {
			return nil, zero, ErrConflict
		}
	}
	// Exercise the same observation validation as the response protocol.
	// No message is sent or signed during anchor encoding.
	if _, err := r.Message(a.RecordPin); err != nil {
		return nil, zero, ErrConflict
	}
	body, err := json.Marshal(a)
	if err != nil || len(body) > maxPairedIssuerAnchorSize-len(pairedIssuerAnchorDomain) {
		return nil, zero, ErrConflict
	}
	raw := append([]byte(pairedIssuerAnchorDomain), body...)
	return raw, sha256.Sum256(raw), nil
}

func decodePairedIssuerAnchor(raw []byte, pin [32]byte) (pairedIssuerAnchor, error) {
	var a pairedIssuerAnchor
	if len(raw) > maxPairedIssuerAnchorSize || pin == [32]byte{} || !bytes.HasPrefix(raw, []byte(pairedIssuerAnchorDomain)) ||
		sha256.Sum256(raw) != pin || json.Unmarshal(raw[len(pairedIssuerAnchorDomain):], &a) != nil {
		return pairedIssuerAnchor{}, ErrConflict
	}
	// Exact re-encoding also rejects duplicate fields and lossy array decodes.
	canonical, _, err := a.encode()
	if err != nil || !bytes.Equal(raw, canonical) {
		return pairedIssuerAnchor{}, ErrConflict
	}
	return a, nil
}
