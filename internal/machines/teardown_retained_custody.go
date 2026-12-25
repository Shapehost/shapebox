package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// The custodian retains the complete ordered baseline independently. The
// reviewer sends only a nonce. Neither the local request nor the archive
// being checked may select the custodian key or the signing inputs.
type retainedDisclosureCustody struct {
	key   [32]byte
	fetch func(context.Context, [32]byte) ([]byte, error)
}

func retainedDisclosureDigest(pins []retainedDisclosurePin, key [32]byte) ([32]byte, error) {
	var zero [32]byte
	if key == zero || len(pins) == 0 || len(pins) > 32 {
		return zero, ErrConflict
	}
	// Use an explicit wire projection. retainedDisclosurePin has private fields.
	type entry struct {
		Plan, Receipt string
		Export        teardownExportPins
		Successor     teardownAssignmentAnchor
	}
	ordered := make([]entry, len(pins))
	for i, pin := range pins {
		scope := pin.export.Scope
		if len(scope.Schema) > 63 || !utf8.ValidString(scope.Schema) || strings.ContainsRune(scope.Schema, 0) ||
			key == scope.Key || key == pin.export.Keys[0] || key == pin.export.Keys[1] ||
			!pin.export.valid() || !commandHash.MatchString(pin.plan) || !commandHash.MatchString(pin.receipt) ||
			pin.plan == pin.receipt || pin.plan == strings.Repeat("0", 64) || pin.receipt == strings.Repeat("0", 64) ||
			scope.Installation.DataIdentity != pins[0].export.Scope.Installation.DataIdentity {
			return zero, ErrConflict
		}
		expected := pin.export.Tip
		expected.Seq++
		expected.Hash = pin.successor.Hash
		if expected.Hash == zero || expected.Hash == pin.export.Tip.Hash || pin.successor != expected {
			return zero, ErrConflict
		}
		for _, earlier := range pins[:i] {
			prior := earlier.export.Scope
			if pin.plan == earlier.plan || pin.receipt == earlier.receipt || pin.plan == earlier.receipt || pin.receipt == earlier.plan ||
				scope.NodeID == prior.NodeID || scope.InstallPlanSHA256 == prior.InstallPlanSHA256 ||
				scope.Installation.Enrollment == prior.Installation.Enrollment || pin.successor.Hash == earlier.successor.Hash {
				return zero, ErrConflict
			}
		}
		ordered[i] = entry{pin.plan, pin.receipt, pin.export, pin.successor}
	}
	raw, err := json.Marshal(ordered)
	if err != nil {
		return zero, ErrConflict
	}
	return sha256.Sum256(raw), nil
}

func retainedDisclosureMessage(pins []retainedDisclosurePin, key, nonce [32]byte) ([]byte, error) {
	digest, err := retainedDisclosureDigest(pins, key)
	if err != nil || nonce == [32]byte{} {
		return nil, ErrConflict
	}
	return retainedDisclosureChallenge(digest, key, nonce), nil
}

func retainedDisclosureChallenge(digest, key, nonce [32]byte) []byte {
	msg := append([]byte("shapebox/retained-disclosure-custody/v1\x00"), nonce[:]...)
	msg = append(msg, key[:]...)
	return append(msg, digest[:]...)
}

func (c retainedDisclosureCustody) current(ctx context.Context, digest [32]byte) bool {
	if !pairedCustodyLive(ctx) || c.fetch == nil || digest == [32]byte{} || c.key == [32]byte{} {
		return false
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == [32]byte{} {
		return false
	}
	sig, err := c.fetch(ctx, nonce)
	return err == nil && ed25519.Verify(c.key[:], retainedDisclosureChallenge(digest, c.key, nonce), sig) && pairedCustodyLive(ctx)
}
