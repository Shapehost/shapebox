package teardownproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// PairedReference identifies the original signed custody envelope and file.
// Digest covers the envelope, including its signature.
type PairedReference struct {
	Key, Digest   [32]byte
	Device, Inode uint64
}

const pairedReferenceDomain = "shapebox/teardown-paired-reference/v1\x00"

// PairedReferenceSize is the exact length of a version 1 reference.
const PairedReferenceSize = len(pairedReferenceDomain) + 3*sha256.Size + 2*8

// ReferenceMessage binds the custody key, envelope digest and big-endian
// device and inode numbers to the original paired observation.
func (r PairedRevalidation) ReferenceMessage(ref PairedReference) ([]byte, error) {
	if !r.valid() || ref.Key == [32]byte{} || ref.Key == r.InventoryKey || ref.Digest == [32]byte{} || ref.Inode == 0 {
		return nil, errors.New("invalid paired custody reference")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	scope := sha256.Sum256(raw)
	msg := append([]byte(pairedReferenceDomain), scope[:]...)
	msg = append(msg, ref.Key[:]...)
	msg = append(msg, ref.Digest[:]...)
	msg = binary.BigEndian.AppendUint64(msg, ref.Device)
	return binary.BigEndian.AppendUint64(msg, ref.Inode), nil
}

// RecoverReference checks an independently retained SHA-256 pin over the
// complete reference. Recovery supplies only the inputs for custody checks.
func (r PairedRevalidation) RecoverReference(raw []byte, pin [32]byte) (PairedReference, error) {
	if len(raw) != PairedReferenceSize || pin == [32]byte{} || sha256.Sum256(raw) != pin {
		return PairedReference{}, errors.New("invalid paired reference pin")
	}
	fields := raw[len(pairedReferenceDomain)+sha256.Size:]
	ref := PairedReference{
		Key:    [32]byte(fields[:32]),
		Digest: [32]byte(fields[32:64]),
		Device: binary.BigEndian.Uint64(fields[64:72]),
		Inode:  binary.BigEndian.Uint64(fields[72:]),
	}
	want, err := r.ReferenceMessage(ref)
	if err != nil || !bytes.Equal(raw, want) {
		return PairedReference{}, errors.New("invalid paired reference binding")
	}
	return ref, nil
}
