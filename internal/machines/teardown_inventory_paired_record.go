package machines

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const (
	pairedRecordDomain  = "shapebox/teardown-paired-issuer/v1\x00"
	pairedRecordHeader  = len(pairedRecordDomain) + sha256.Size + 4
	pairedRecordFixed   = pairedRecordHeader + 3*ed25519.SignatureSize
	maxPairedRecordSize = pairedRecordFixed + 4<<20
)

// Use the validated observation encoding with the inventory digest as a
// deterministic binding. This is hashed only, never signed as a challenge.
func pairedRecordScope(expected teardownproof.PairedRevalidation, inventory teardownSignedReview, approvals [2][]byte) ([32]byte, error) {
	var zero [ed25519.SignatureSize]byte
	if len(inventory.Body) == 0 || len(inventory.Body) > 4<<20 || len(inventory.Signature) != ed25519.SignatureSize ||
		len(approvals[0]) != ed25519.SignatureSize || len(approvals[1]) != ed25519.SignatureSize ||
		bytes.Equal(approvals[0], zero[:]) || bytes.Equal(approvals[1], zero[:]) || bytes.Equal(approvals[0], approvals[1]) {
		return [32]byte{}, ErrConflict
	}
	digest := sha256.Sum256(inventory.Body)
	message, err := expected.Message(digest)
	if err != nil || hex.EncodeToString(digest[:]) != expected.ExportSHA256 ||
		!ed25519.Verify(expected.InventoryKey[:], inventory.Body, inventory.Signature) {
		return [32]byte{}, ErrConflict
	}
	return sha256.Sum256(message), nil
}

// Store the signed inventory and ordered approvals without their trust
// anchors. The caller must retain the returned digest independently.
func encodePairedRecord(expected teardownproof.PairedRevalidation, inventory teardownSignedReview, approvals [2][]byte) ([]byte, [32]byte, error) {
	scope, err := pairedRecordScope(expected, inventory, approvals)
	if err != nil {
		return nil, [32]byte{}, err
	}
	raw := make([]byte, 0, pairedRecordFixed+len(inventory.Body))
	raw = append(raw, pairedRecordDomain...)
	raw = append(raw, scope[:]...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(inventory.Body)))
	raw = append(raw, inventory.Body...)
	raw = append(raw, inventory.Signature...)
	raw = append(raw, approvals[0]...)
	raw = append(raw, approvals[1]...)
	return raw, sha256.Sum256(raw), nil
}

// Decoding alone cannot verify either administrator. Pass both outputs to
// recoverPairedRevalidation with independently retained installation pins.
func decodePairedRecord(raw []byte, pin [32]byte, expected teardownproof.PairedRevalidation) (teardownSignedReview, [2][]byte, error) {
	if len(raw) <= pairedRecordFixed || len(raw) > maxPairedRecordSize || pin == [32]byte{} ||
		sha256.Sum256(raw) != pin || !bytes.HasPrefix(raw, []byte(pairedRecordDomain)) ||
		binary.BigEndian.Uint32(raw[pairedRecordHeader-4:]) != uint32(len(raw)-pairedRecordFixed) {
		return teardownSignedReview{}, [2][]byte{}, ErrConflict
	}
	end := len(raw) - 3*ed25519.SignatureSize
	signatures := raw[end:]
	inventory := teardownSignedReview{
		Body:      bytes.Clone(raw[pairedRecordHeader:end]),
		Signature: bytes.Clone(signatures[:ed25519.SignatureSize]),
	}
	approvals := [2][]byte{
		bytes.Clone(signatures[ed25519.SignatureSize : 2*ed25519.SignatureSize]),
		bytes.Clone(signatures[2*ed25519.SignatureSize:]),
	}
	scope, err := pairedRecordScope(expected, inventory, approvals)
	if err != nil || !bytes.Equal(raw[len(pairedRecordDomain):pairedRecordHeader-4], scope[:]) {
		return teardownSignedReview{}, [2][]byte{}, ErrConflict
	}
	return inventory, approvals, nil
}
