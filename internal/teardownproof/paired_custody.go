package teardownproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
)

const pairedCustodyDomain = "shapebox/teardown-paired-custody/v1\x00"

// PairedCustodySize includes the fixed-width custody message and its Ed25519 signature.
const PairedCustodySize = len(pairedCustodyDomain) + 3*sha256.Size + ed25519.PublicKeySize + ed25519.SignatureSize

// CustodyMessage binds the original observation, review record digest and
// plan commitment to a separately pinned custody key. It has no freshness
// challenge and cannot authorize apply.
func (r PairedRevalidation) CustodyMessage(record, commitment, key [32]byte) ([]byte, error) {
	if !r.valid() || record == [32]byte{} || commitment == [32]byte{} || key == [32]byte{} || key == r.InventoryKey {
		return nil, errors.New("invalid paired custody pins")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	scope := sha256.Sum256(raw)
	msg := append([]byte(pairedCustodyDomain), scope[:]...)
	msg = append(msg, record[:]...)
	msg = append(msg, commitment[:]...)
	return append(msg, key[:]...), nil
}

// VerifyCustody requires an independently retained public key and digest of
// the entire signed envelope. The recovered pins still require a fresh
// comparison against the locked workspace and control plane.
func (r PairedRevalidation) VerifyCustody(envelope []byte, key, digest [32]byte) (record, commitment [32]byte, err error) {
	var zero [32]byte
	if len(envelope) != PairedCustodySize || digest == zero || sha256.Sum256(envelope) != digest {
		return zero, zero, errors.New("invalid paired custody envelope")
	}
	const start = len(pairedCustodyDomain) + sha256.Size
	const end = PairedCustodySize - ed25519.SignatureSize
	record = [32]byte(envelope[start:])
	commitment = [32]byte(envelope[start+sha256.Size:])
	msg, err := r.CustodyMessage(record, commitment, key)
	if err != nil || !bytes.Equal(msg, envelope[:end]) || !ed25519.Verify(key[:], msg, envelope[end:]) {
		return zero, zero, errors.New("invalid paired custody proof")
	}
	return record, commitment, nil
}
