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
	digest hash.Hash
	size   int64
	head   [32]byte
}

func (p *rowPinWriter) add(row Row) error {
	row.OccurredAt = row.OccurredAt.UTC()
	line, err := json.Marshal(row)
	if err != nil || len(line) > 64<<10 || p.size > (64<<30)-int64(len(line))-1 {
		return errors.New("audit: snapshot exceeds offline row format limits")
	}
	line = append(line, '\n')
	p.digest.Write(line)
	p.size += int64(len(line))
	return nil
}

// ReviewDatabaseExpiryWithRowsPin hashes every verified row after previous
// (zero for genesis), including rows through the proposed cut. It emits no
// events and returns no pin unless the entire signed review succeeds.
func ReviewDatabaseExpiryWithRowsPin(ctx context.Context, db *sql.DB, installation, firstKey [32]byte, checkpoints []SignedCheckpoint, previous, boundary int64) (ExpiryReview, RowsPin, error) {
	if previous < 0 || boundary < previous {
		return ExpiryReview{}, RowsPin{}, errors.New("audit: invalid expiry range")
	}
	pin := rowPinWriter{digest: sha256.New()}
	review, err := reviewDatabaseExpiryBoundary(ctx, db, installation, firstKey, checkpoints, previous, boundary, &pin)
	if err != nil {
		return ExpiryReview{}, RowsPin{}, err
	}
	return review, RowsPin{Bytes: pin.size, SHA256: hex.EncodeToString(pin.digest.Sum(nil)), HeadHash: hex.EncodeToString(pin.head[:])}, nil
}
