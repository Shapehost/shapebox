package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Each trusted delivery must commit to its independently provisioned
// recipient and return that recipient's acknowledgement. A successful
// delivery cannot replace either live administrator session or signature.
type teardownCommitment struct {
	Actor  string
	Key    [ed25519.PublicKeySize]byte
	Digest string
}

type teardownDelivery func(context.Context, teardownCommitment) (teardownCommitment, error)

// Provision these inputs separately from the issuer's offer. Only the
// reviewed digest leaves the comparison, never the history or a signing key.
type teardownApprovalReview struct {
	store, reader *Store
	authority     teardownAssignmentAuthority
	pins          teardownExportPins
	source        teardownReviewSource
	paired        bool // paired-only, without ordinary assignments
	deliver       [2]teardownDelivery
}

type teardownApprovalReviewKey struct{}

func withTeardownApprovalReview(ctx context.Context, r teardownApprovalReview) context.Context {
	r.authority.Witness = bytes.Clone(r.authority.Witness)
	return context.WithValue(ctx, teardownApprovalReviewKey{}, r)
}

type approvalWindow struct {
	IssuedAt, ExpiresAt int64
}

func (w approvalWindow) live(ctx context.Context) bool {
	return w.IssuedAt > 0 && w.ExpiresAt-w.IssuedAt == 300 &&
		teardownExportLive(ctx, w.IssuedAt, w.ExpiresAt, time.Now().Unix())
}

// Use only the issuance second from the signed candidate. Rebuild the
// expiration, history and statement under the separately supplied pins.
func (r teardownApprovalReview) verify(ctx context.Context, inv teardownSignedReview) (string, error) {
	p, a := r.pins, r.authority
	if ctx == nil || assignmentReviewExpired(ctx) || !p.valid() || !teardownRequesterMatches(ctx, p.Scope.Actor) ||
		r.store == nil || r.store.db == nil || r.reader == nil || r.reader.db == nil || r.reader.db == r.store.db ||
		r.source == nil || !a.validForRead() || len(inv.Body) > 4<<20 || len(inv.Signature) != ed25519.SignatureSize {
		return "", ErrConflict
	}
	a.Witness = bytes.Clone(a.Witness)
	key, retained := [32]byte(a.Witness), a.Retained
	if key == p.Scope.Key || key == p.Keys[0] || key == p.Keys[1] ||
		retained.NodeID != p.Scope.NodeID || retained.InstallPlanSHA256 != p.Scope.InstallPlanSHA256 ||
		retained.GenerationSHA256 != p.Scope.GenerationSHA256 || retained.Seq > p.Tip.Seq {
		return "", ErrConflict
	}
	inv.Body, inv.Signature = bytes.Clone(inv.Body), bytes.Clone(inv.Signature)
	var window approvalWindow
	if !ed25519.Verify(p.Scope.Key[:], inv.Body, inv.Signature) || json.Unmarshal(inv.Body, &window) != nil || !window.live(ctx) {
		return "", ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(window.ExpiresAt, 0))
	defer cancel()
	refresh := func(step context.Context) error {
		scope, err := r.source(step)
		if err != nil || scope != p.Scope || !window.live(step) {
			return ErrConflict
		}
		return nil
	}
	var candidate teardownAssignmentReview
	for i := range 2 {
		if !window.live(ctx) || refresh(ctx) != nil {
			return "", ErrConflict
		}
		if r.paired {
			tip, err := r.reader.witnessedPairedTip(ctx, a, p, r.source, window.IssuedAt, window.ExpiresAt, nil)
			if err != nil || tip != p.Tip {
				return "", ErrConflict
			}
		} else {
			head, err := r.reader.readTeardownAssignmentsWithRefresh(ctx, p.Scope.Actor, p.Scope.Schema, a, refresh, nil)
			if err != nil || head.Anchor != p.Tip || i > 0 && head != candidate.head {
				return "", ErrConflict
			}
			candidate.head = head
		}
		// Check the same tip inside the inventory snapshot, even for
		// paired histories where the assignment head must remain empty.
		evidence, err := r.store.teardownEvidenceInSnapshot(ctx, p.Scope, p.Tip, nil, true)
		if err != nil || !window.live(ctx) {
			return "", ErrConflict
		}
		body, err := encodeTeardownInventory(p.Scope, candidate.head, window.IssuedAt, window.IssuedAt+300, evidence)
		if err != nil || !bytes.Equal(body, inv.Body) {
			return "", ErrConflict
		}
		candidate.inventory = teardownSignedReview{Body: body, Signature: inv.Signature}
	}
	statement, err := p.statement(candidate)
	if err != nil || r.store.checkTeardownApprovers(ctx, p) != nil || !window.live(ctx) {
		return "", ErrConflict
	}
	digest := sha256.Sum256(statement)
	return hex.EncodeToString(digest[:]), nil
}
