package teardownproof

import (
	"bytes"
	"errors"
)

// MaxPairedChallengeBytes bounds the complete unsigned request. A transport
// must reject a longer input before calling Match, never truncate it.
const MaxPairedChallengeBytes = 4096

var errPairedChallenge = errors.New("invalid paired challenge")

// PairedChallenge contains only local pins. Never decode these fields from
// the peer. History refresh leaves Purpose, Plan and Client empty. A
// qualified comparison requires an independently selected purpose and both
// the retained plan and the settled client.
type PairedChallenge struct {
	Expected PairedRevalidation
	Purpose  QualifiedPurpose
	Plan     PairedPlan
	Client   QualifiedClient
}

// Encode uses the exact message the verifier expects the issuer to sign.
// Supply a fresh random nonce for every request.
func (c PairedChallenge) Encode(nonce [32]byte) ([]byte, error) {
	var raw []byte
	var err error
	switch c.Purpose {
	case "":
		if c.Plan != (PairedPlan{}) || c.Client != (QualifiedClient{}) {
			return nil, errPairedChallenge
		}
		raw, err = c.Expected.Message(nonce)
	case QualifiedReview:
		raw, err = c.Expected.QualifiedPlanMessage(c.Plan, c.Client, nonce)
	case QualifiedPreApply:
		raw, err = c.Expected.QualifiedPreApplyMessage(c.Plan, c.Client, nonce)
	default:
		return nil, errPairedChallenge
	}
	if err != nil || len(raw) > MaxPairedChallengeBytes {
		return nil, errPairedChallenge
	}
	return raw, nil
}

// Match extracts only the nonce and reconstructs the complete message from
// the receiver's pins. Success proves neither freshness nor authorization.
// The issuer still checks custody, administrator status and current history.
func (c PairedChallenge) Match(raw []byte) ([32]byte, error) {
	var zero [32]byte
	if len(raw) < len(zero) || len(raw) > MaxPairedChallengeBytes {
		return zero, errPairedChallenge
	}
	// The history message puts its nonce before the canonical observation.
	// Both qualified messages end with it.
	offset := len(raw) - len(zero)
	if c.Purpose == "" {
		offset = len(pairedHistoryDomain)
		if len(raw) < offset+len(zero) {
			return zero, errPairedChallenge
		}
	}
	nonce := [32]byte(raw[offset:])
	want, err := c.Encode(nonce)
	if err != nil || !bytes.Equal(raw, want) {
		return zero, errPairedChallenge
	}
	return nonce, nil
}
