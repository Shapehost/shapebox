package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
)

// RowsPin describes the exact LF-terminated offline input for a signed snapshot.
// The signed head authenticates the chain. It does not sign this serialization.
type RowsPin struct {
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
	HeadHash string `json:"head_hash"`
}

type rowPinWriter struct {
	digest        hash.Hash
	size          int64
	head          [32]byte
	boundary      int64
	retained      hash.Hash
	retainedBytes int64
}

func (p *rowPinWriter) add(row Row) error {
	row.OccurredAt = row.OccurredAt.UTC()
	line, err := json.Marshal(row)
	if err != nil || len(line) > 64<<10 || p.size > (64<<30)-int64(len(line))-1 {
		return errors.New("audit: snapshot exceeds offline row format limits")
	}
	line = append(line, '\n')
	p.digest.Write(line)
	if p.retained != nil && row.Seq > p.boundary {
		p.retained.Write(line)
		p.retainedBytes += int64(len(line))
	}
	p.size += int64(len(line))
	return nil
}

// ReviewDatabaseExpiryWithRowsPin hashes every verified row after previous
// (zero for genesis), including rows through the proposed cut. It emits no
// events and returns no pin unless the entire signed review succeeds.
func ReviewDatabaseExpiryWithRowsPin(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64) (ExpiryReview, RowsPin, error) {
	review, rows, _, err := reviewExpiryPins(ctx, db, installation, firstKey, checkpoints, previous, boundary, false)
	return review, rows, err
}

// ReviewDatabaseExpiryWithRetainedPin additionally hashes the hypothetical
// suffix strictly after boundary in the same read-only snapshot. Both pins
// are serialization expectations only. Inspect the age review separately.
func ReviewDatabaseExpiryWithRetainedPin(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64) (ExpiryReview, RowsPin, RowsPin, error) {
	return reviewExpiryPins(ctx, db, installation, firstKey, checkpoints, previous, boundary, true)
}

func reviewExpiryPins(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64, retained bool) (ExpiryReview, RowsPin, RowsPin, error) {
	if previous < 0 || boundary < previous {
		return ExpiryReview{}, RowsPin{}, RowsPin{}, errors.New("audit: invalid expiry range")
	}
	pin := rowPinWriter{digest: sha256.New(), boundary: boundary}
	if retained {
		pin.retained = sha256.New()
	}
	review, err := reviewDatabaseExpiryBoundary(ctx, db, installation, firstKey, checkpoints, previous, boundary, &pin)
	if err != nil {
		return ExpiryReview{}, RowsPin{}, RowsPin{}, err
	}
	head := hex.EncodeToString(pin.head[:])
	var suffix RowsPin
	if retained {
		suffix = RowsPin{Bytes: pin.retainedBytes, SHA256: hex.EncodeToString(pin.retained.Sum(nil)), HeadHash: head}
	}
	return review, RowsPin{Bytes: pin.size, SHA256: hex.EncodeToString(pin.digest.Sum(nil)), HeadHash: head}, suffix, nil
}
