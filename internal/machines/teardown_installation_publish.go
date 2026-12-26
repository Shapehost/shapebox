//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// publishColdSuccessor runs at the custodian with its own restricted reader.
// The operator supplies the original approval pins and independently retained
// successor. Neither a witness response nor a SQL observation sets that pin.
// This comparison cannot release an export or authorize teardown.
func (reader *Store) publishColdSuccessor(ctx context.Context, path string, key [32]byte, authority teardownAssignmentAuthority, p teardownExportPins, inv teardownSignedReview, approvals [2][]byte) ([32]byte, error) {
	var zero [32]byte
	if !pairedCustodyLive(ctx) || reader == nil || reader.db == nil || !teardownRequesterMatches(ctx, p.Scope.Actor) ||
		!authority.validForRead() || !coldSuccessorKeys(p, key, [32]byte(authority.Witness)) || !exactColdSuccessor(p.Tip, authority.Retained) ||
		len(inv.Body) > 4<<20 || len(inv.Signature) != ed25519.SignatureSize ||
		len(approvals[0]) != ed25519.SignatureSize || len(approvals[1]) != ed25519.SignatureSize {
		return zero, ErrConflict
	}
	authority.Witness = bytes.Clone(authority.Witness)
	inv = teardownSignedReview{Body: bytes.Clone(inv.Body), Signature: bytes.Clone(inv.Signature)}
	approved, err := p.verify(teardownAssignmentReview{inventory: inv}, approvals)
	var claims teardownproof.Claims
	if err != nil || json.Unmarshal(inv.Body, &claims) != nil || claims.Paired == nil {
		return zero, ErrConflict
	}
	head := authority.Retained
	record := coldSuccessorRecord{p, approved.pairedObservation(head), key, [32]byte(authority.Witness)}
	return record.publish(ctx, path, func(step context.Context) error {
		current, err := authority.current(step)
		if err != nil || current != head || !pairedCustodyLive(step) {
			return ErrConflict
		}
		// Reject an earlier disclosure under the same challenge, then
		// recheck both administrators, maintenance and the final event.
		if _, err := coldInstallationRows(step, reader.db, p.Scope, head, approved); err != nil {
			return ErrConflict
		}
		tip, err := reader.pairedExportTip(step, p, head, approved)
		if err != nil || tip != head {
			return ErrConflict
		}
		return nil
	})
}

// Retain the returned digest separately only on success. A failure may
// leave an occupied destination. Never overwrite it or infer a new pin
// from it. The operator must exclude concurrent writers throughout.
func (r coldSuccessorRecord) publish(ctx context.Context, path string, confirm func(context.Context) error) (pin [32]byte, err error) {
	var zero [32]byte
	if !pairedCustodyLive(ctx) || confirm == nil {
		return zero, ErrConflict
	}
	raw, err := encodeColdSuccessorRecord(r.Pins, r.Observation, r.Key, r.Witness)
	if err != nil {
		return zero, ErrConflict
	}
	defer clear(raw)
	ctx, cancel := context.WithDeadline(ctx, time.Unix(r.Observation.ExpiresAt, 0))
	defer cancel()
	live := func() bool {
		return teardownExportLive(ctx, r.Observation.IssuedAt, r.Observation.ExpiresAt, time.Now().Unix())
	}
	if !live() {
		return zero, ErrConflict
	}
	file, err := openAssignmentDestination(ctx, path)
	if err != nil {
		return zero, ErrConflict
	}
	defer func() {
		if file.close() != nil || !live() {
			pin, err = zero, ErrConflict
		}
	}()
	digest := sha256.Sum256(raw)
	if !live() || confirm(ctx) != nil || !live() || file.write(ctx, raw) != nil ||
		!live() || confirm(ctx) != nil || !live() || !file.matches(ctx, digest) {
		return zero, ErrConflict
	}
	return digest, nil
}
