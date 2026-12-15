package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// SignedCheckpoint is a detached checkpoint from the initial, unpruned
// epoch. Seq also determines the event count. IDs are raw SHA-256 digests.
// The installation ID is supplied by the verifier, never by the database.
type SignedCheckpoint struct {
	Seq                                    int64
	RowHash                                [32]byte
	CreatedMicros                          int64
	KeyID, MACKeyID                        [32]byte
	NextKeyID, NextPublicKey, NextMACKeyID [32]byte
	Signature                              [64]byte
}

var (
	ErrCheckpointSignature = errors.New("audit: signature_invalid")
	ErrCheckpointMismatch  = errors.New("audit: anchor_mismatch")
)

// CheckpointError identifies a rejected checkpoint or the first broken
// event without disclosing the row, key, or signature.
type CheckpointError struct {
	Failure
	cause error
}

func (e *CheckpointError) Error() string {
	return fmt.Sprintf("audit: %s at sequence %d", e.Kind, e.Seq)
}
func (e *CheckpointError) Unwrap() error { return e.cause }

func checkpointError(seq int64, kind string, cause error) error {
	return &CheckpointError{Failure: Failure{Seq: seq, Kind: kind}, cause: cause}
}

// signingBytes follows audit-log §3.1 and the field framing of Canonical.
// Zero successor fields encode as empty, not 32 bytes of padding.
func (c SignedCheckpoint) signingBytes(installation [32]byte) []byte {
	b := []byte("agents-cloud/audit-checkpoint/v1\x00")
	field := func(p []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	field(installation[:])
	field(binary.BigEndian.AppendUint64(nil, uint64(c.Seq)))
	field(c.RowHash[:])
	field(binary.BigEndian.AppendUint64(nil, uint64(c.CreatedMicros)))
	field(c.KeyID[:])
	field(c.MACKeyID[:])
	for _, next := range [][32]byte{c.NextKeyID, c.NextPublicKey, c.NextMACKeyID} {
		if next == [32]byte{} {
			field(nil)
		} else {
			field(next[:])
		}
	}
	return b
}

// CheckpointReview distinguishes signed coverage from an unchecked tail.
// It is not a MAC verification, a freshness proof or permission to prune.
type CheckpointReview struct {
	LastSignedSeq  int64
	UnsignedEvents int64
}

// VerifyCheckpoints requires a complete, independently retained set for
// this installation and its pinned initial public key. An omitted trailing
// checkpoint cannot be discovered from the database. Callers must establish
// completeness and freshness outside this function.
func VerifyCheckpoints(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint) (CheckpointReview, error) {
	// The authorized hashes must not change during database I/O.
	checkpoints = slices.Clone(checkpoints)
	if err := verifySignatures(ctx, installation, firstKey, checkpoints); err != nil {
		return CheckpointReview{}, err
	}
	next := 0
	check := func(row Row) error {
		if next < len(checkpoints) && row.Seq == checkpoints[next].Seq {
			if !bytes.Equal(row.RowHash, checkpoints[next].RowHash[:]) {
				return checkpointError(row.Seq, "anchor_mismatch", ErrCheckpointMismatch)
			}
			next++
		}
		return nil
	}
	receipt, err := verifyDatabase(ctx, db, 1, false, nil, check)
	if err != nil {
		return CheckpointReview{}, err
	}
	if receipt.Failure != nil {
		return CheckpointReview{}, &CheckpointError{Failure: *receipt.Failure, cause: ErrBrokenChain}
	}
	if next != len(checkpoints) {
		return CheckpointReview{}, checkpointError(checkpoints[next].Seq, "anchor_mismatch", ErrCheckpointMismatch)
	}
	last := checkpoints[next-1].Seq
	return CheckpointReview{LastSignedSeq: last, UnsignedEvents: receipt.Events - last}, nil
}

func verifySignatures(ctx context.Context, installation, key [32]byte, checkpoints []SignedCheckpoint) error {
	var zero [32]byte
	if installation == zero || key == zero || len(checkpoints) == 0 {
		return ErrCheckpointSignature
	}
	seenKeys := map[[32]byte]bool{key: true}
	mac := checkpoints[0].MACKeyID
	seenMACs := map[[32]byte]bool{mac: true}
	var seq int64
	for _, c := range checkpoints {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.Seq <= seq || c.RowHash == zero || c.CreatedMicros <= 0 || c.KeyID != sha256.Sum256(key[:]) || mac == zero || c.MACKeyID != mac ||
			!ed25519.Verify(key[:], c.signingBytes(installation), c.Signature[:]) {
			return checkpointError(c.Seq, "signature_invalid", ErrCheckpointSignature)
		}
		seq = c.Seq
		if c.NextPublicKey != zero || c.NextKeyID != zero {
			if c.NextPublicKey == zero || seenKeys[c.NextPublicKey] || sha256.Sum256(c.NextPublicKey[:]) != c.NextKeyID {
				return checkpointError(c.Seq, "signature_invalid", ErrCheckpointSignature)
			}
			key = c.NextPublicKey
			seenKeys[key] = true
		}
		if c.NextMACKeyID != zero {
			if seenMACs[c.NextMACKeyID] {
				return checkpointError(c.Seq, "signature_invalid", ErrCheckpointSignature)
			}
			mac = c.NextMACKeyID
			seenMACs[mac] = true
		}
	}
	return nil
}
