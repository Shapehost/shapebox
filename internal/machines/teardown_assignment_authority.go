package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private offline comparison. The caller independently pins the witness key
// and a previously authenticated point on this installation's audit chain.
// The witness chooses its current scoped tip. It never signs a proposed tip.
type teardownAssignmentAuthority struct {
	Retained teardownAssignmentAnchor
	Witness  ed25519.PublicKey
	Fetch    func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error)
}

type verifiedAssignmentHead = teardownproof.AssignmentHead

// Separate from both an inventory export signature and a general audit
// checkpoint. The nonce has a fixed width before the typed JSON body.
const assignmentHeadDomain = "shapebox/teardown-assignment-head/v1\x00"

// A timer may deliver cancellation after the caller's deadline. Check the
// clock too, so both signed responses must arrive within the review window.
func assignmentReviewExpired(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return ctx.Err() != nil || bounded && !time.Now().Before(deadline)
}

func (s teardownAssignmentAuthority) current(ctx context.Context) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	var nonce [32]byte
	rand.Read(nonce[:])
	if assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	tip, sig, err := s.Fetch(ctx, s.Retained.NodeID, nonce)
	if err != nil || tip.NodeID != s.Retained.NodeID || tip.InstallPlanSHA256 != s.Retained.InstallPlanSHA256 ||
		tip.GenerationSHA256 != s.Retained.GenerationSHA256 || tip.Seq > audit.MaxAssignmentRows || tip.Seq < s.Retained.Seq || tip.Hash == [32]byte{} {
		return zero, ErrConflict
	}
	body, err := json.Marshal(tip)
	msg := append([]byte(assignmentHeadDomain), nonce[:]...)
	if err != nil || !ed25519.Verify(s.Witness, append(msg, body...), sig) || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	return tip, nil
}

// Verify a stable offline snapshot under caller ownership. Keep the current
// tip with the digest: a later review must not silently reuse an older head
// merely because unrelated audit events left the assignment set unchanged.
func (s teardownAssignmentAuthority) verify(ctx context.Context, rows []audit.Row, records teardownAssignmentRecords) (verifiedAssignmentHead, error) {
	var zero verifiedAssignmentHead
	pin := s.Retained
	if ctx == nil || ctx.Err() != nil || s.Fetch == nil || len(s.Witness) != ed25519.PublicKeySize ||
		!text(pin.NodeID, 128) || !utf8.ValidString(pin.NodeID) || !commandHash.MatchString(pin.InstallPlanSHA256) ||
		!commandHash.MatchString(pin.GenerationSHA256) || pin.Seq < 1 || len(rows) > audit.MaxAssignmentRows || pin.Seq > int64(len(rows)) || pin.Hash == [32]byte{} {
		return zero, ErrConflict
	}
	s.Witness = bytes.Clone(s.Witness)
	tip, err := s.current(ctx)
	if err != nil || !bytes.Equal(rows[pin.Seq-1].RowHash, pin.Hash[:]) {
		return zero, ErrConflict
	}
	// The existing verifier checks every row from genesis, including the
	// retained row, against the independently authenticated current head.
	digest, err := teardownAssignmentDigest(tip, rows, records)
	if err != nil || ctx.Err() != nil {
		return zero, ErrConflict
	}
	refreshed, err := s.current(ctx)
	if err != nil || refreshed != tip {
		return zero, ErrConflict
	}
	return verifiedAssignmentHead{Anchor: tip, AssignmentsSHA256: digest}, nil
}
