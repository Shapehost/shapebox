//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const (
	coldRecordDomain   = "shapebox/teardown-cold-successor-record/v1\x00"
	maxColdRecordBytes = 16 << 10
)

type coldSuccessorRecord struct {
	Pins         teardownExportPins
	Observation  teardownproof.PairedRevalidation
	Key, Witness [32]byte
}

// Encode the custodian's own observation of a committed export. Use the
// successor hash only for structural validation. Never sign this projection.
func encodeColdSuccessorRecord(p teardownExportPins, o teardownproof.PairedRevalidation, key, witness [32]byte) ([]byte, error) {
	if _, err := coldSuccessorMessage(p, o, key, witness, o.Successor.Hash); err != nil {
		return nil, ErrConflict
	}
	raw, err := json.Marshal(coldSuccessorRecord{p, o, key, witness})
	if err != nil || len(raw)+len(coldRecordDomain) > maxColdRecordBytes {
		return nil, ErrConflict
	}
	return append([]byte(coldRecordDomain), raw...), nil
}

// Provision the location, SHA-256 pin, keys and signer separately from the
// issuer. The issuer sends only a nonce and cannot select a retained head.
type retainedColdSuccessor struct {
	path         string
	pin          [32]byte
	key, witness [32]byte
	sign         teardownReviewSigner
	inputs       func(context.Context) bool
}

func (s retainedColdSuccessor) intact(ctx context.Context) bool {
	return pairedCustodyLive(ctx) && (s.inputs == nil || s.inputs(ctx))
}

func (s retainedColdSuccessor) read(ctx context.Context, file *pairedPrivateFile) (coldSuccessorRecord, error) {
	var zero, record coldSuccessorRecord
	if !s.intact(ctx) || !file.intact() {
		return zero, ErrConflict
	}
	raw := make([]byte, file.record.size)
	defer clear(raw)
	if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) || sha256.Sum256(raw) != s.pin ||
		!bytes.HasPrefix(raw, []byte(coldRecordDomain)) || json.Unmarshal(raw[len(coldRecordDomain):], &record) != nil {
		return zero, ErrConflict
	}
	canonical, err := encodeColdSuccessorRecord(record.Pins, record.Observation, s.key, s.witness)
	if err != nil || !bytes.Equal(raw, canonical) || !file.intact() || !s.intact(ctx) {
		return zero, ErrConflict
	}
	return record, nil
}

// Hold both descriptors across the two reads and the signature. Even an
// identical file exchanged while the signer runs invalidates the response.
func (s retainedColdSuccessor) reply(ctx context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	if !pairedCustodyLive(ctx) || nonce == [32]byte{} || s.pin == [32]byte{} || s.sign == nil {
		return teardownAssignmentAnchor{}, nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, s.path, int64(len(coldRecordDomain)+1), maxColdRecordBytes)
	if err != nil {
		return teardownAssignmentAnchor{}, nil, ErrConflict
	}
	defer file.close()
	c := coldSuccessorCustodian{
		key: s.key, witness: s.witness, sign: s.sign,
		observe: func(step context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error) {
			r, err := s.read(step, file)
			return r.Pins, r.Observation, err
		},
	}
	return c.reply(ctx, nonce)
}
