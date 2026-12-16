package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A trusted reviewer supplies installation scope, a fresh challenge and an
// independently maintained revision. No caller-supplied export selects these.
// The revision must advance even on a change which is subsequently reversed.
type teardownReviewScope struct {
	Installation teardownInstallationPins
	// An independent installation pin, checked in both database snapshots.
	Schema                                                        string
	Actor, NodeID, GenerationSHA256, InstallPlanSHA256, Challenge string
	// This historical ID is independent of the fresh review challenge.
	QualificationChallengeID string
	Snapshot                 uint64
	Key                      [ed25519.PublicKeySize]byte
}

type teardownReviewSource func(context.Context) (teardownReviewScope, error)
type teardownReviewSigner func(context.Context, []byte) ([]byte, error)
type teardownSignedReview = teardownproof.SignedReview

var reviewIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Validate the full scope before the combined review reads audit history
// or sends the first challenge to the independent witness.
func (scope teardownReviewScope) valid() bool {
	return scope.Schema != "" && reviewIdentity.MatchString(scope.Actor) && reviewIdentity.MatchString(scope.NodeID) &&
		commandHash.MatchString(scope.GenerationSHA256) && commandHash.MatchString(scope.InstallPlanSHA256) &&
		commandHash.MatchString(scope.Challenge) && commandID.MatchString(scope.QualificationChallengeID) &&
		scope.Snapshot != 0 && scope.Key != [ed25519.PublicKeySize]byte{}
}

// reviewTeardownJournal is restricted to paired histories without ordinary
// assignments. The node still has to reconstruct every owner independently
// from its locked journal and warm manifests before accepting this review.
func (s *Store) reviewTeardownJournal(ctx context.Context, source teardownReviewSource, sign teardownReviewSigner, clock func() time.Time) (*teardownSignedReview, error) {
	return s.reviewTeardownInventory(ctx, source, sign, clock, &verifiedAssignmentHead{})
}

// This private offline comparison never discloses a partial review. The signer
// is a trusted internal operation. Check the independent review scope and
// owner coverage before signing and again before returning the original bytes.
func (s *Store) reviewTeardownInventory(ctx context.Context, source teardownReviewSource, sign teardownReviewSigner, clock func() time.Time, head *verifiedAssignmentHead) (*teardownSignedReview, error) {
	if ctx == nil || s == nil || s.db == nil || head == nil || source == nil || sign == nil || clock == nil {
		return nil, ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if assignmentReviewExpired(ctx) {
		return nil, context.DeadlineExceeded
	}
	scope, err := source(ctx)
	if err != nil {
		return nil, err
	}
	if assignmentReviewExpired(ctx) || !scope.valid() {
		return nil, ErrConflict
	}
	// The source has populated the independently verified assignment head.
	// Pin the entire value, including unrelated changes to the audit tip.
	expected := *head
	start := clock()
	if start.Unix() <= 0 {
		return nil, ErrConflict
	}
	deadline := start.Add(5 * time.Minute).Unix()
	last := start.Round(0)
	checkWindow := func() error {
		now := clock().Round(0)
		if err := ctx.Err(); err != nil {
			return err
		}
		if assignmentReviewExpired(ctx) || now.Before(last) || now.Unix() >= deadline {
			return ErrConflict
		}
		last = now
		return nil
	}
	read := func() ([]byte, error) {
		return s.teardownInventoryBody(ctx, scope, expected, start.Unix(), deadline, nil)
	}
	body, err := read()
	if err != nil {
		return nil, err
	}
	if err := checkWindow(); err != nil {
		return nil, err
	}
	signature, err := sign(ctx, bytes.Clone(body))
	if err != nil {
		return nil, err
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, ErrConflict
	}
	signature = bytes.Clone(signature)
	if !ed25519.Verify(scope.Key[:], body, signature) {
		return nil, ErrConflict
	}
	if err := checkWindow(); err != nil {
		return nil, err
	}
	// The external refresh can block while local authorization, the cordon
	// or a hold changes. Start the final database snapshot after it returns.
	current, err := source(ctx)
	if err != nil {
		return nil, err
	}
	if current != scope || *head != expected {
		return nil, ErrConflict
	}
	if err := checkWindow(); err != nil {
		return nil, err
	}
	again, err := read()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(body, again) {
		return nil, ErrConflict
	}
	if err := checkWindow(); err != nil {
		return nil, err
	}
	return &teardownSignedReview{Body: body, Signature: signature}, nil
}

func (s *Store) teardownInventoryBody(ctx context.Context, scope teardownReviewScope, expected verifiedAssignmentHead, issued, deadline int64, approved *approvedTeardownExport) ([]byte, error) {
	if assignmentReviewExpired(ctx) {
		return nil, ErrConflict
	}
	evidence, err := s.teardownEvidenceSnapshot(ctx, scope, expected, approved)
	if err != nil {
		return nil, err
	}
	return encodeTeardownInventory(scope, expected, issued, deadline, evidence)
}

func encodeTeardownInventory(scope teardownReviewScope, expected verifiedAssignmentHead, issued, deadline int64, evidence *teardownInventoryEvidence) ([]byte, error) {
	if !evidence.matchesAssignments(scope, expected) {
		return nil, ErrConflict
	}
	if !evidence.Generation.ValidQualificationGeneration() || evidence.Generation.SHA256() != scope.GenerationSHA256 {
		return nil, ErrConflict
	}
	c := teardownproof.Claims{
		Kind: teardownproof.Kind, Actor: scope.Actor, NodeID: scope.NodeID, Generation: evidence.Generation,
		InstallPlanSHA256: scope.InstallPlanSHA256, Challenge: scope.Challenge, Snapshot: scope.Snapshot,
		QualificationChallengeID: scope.QualificationChallengeID, QualificationReceiptSHA256: evidence.QualificationReceiptSHA256,
		IssuedAt: issued, ExpiresAt: deadline, Paired: evidence.Paired,
	}
	for _, owner := range evidence.Owners {
		c.Machines = append(c.Machines, teardownproof.Machine{NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256, Deleted: true, ReservationReleased: true, Evidence: owner})
	}
	if c.Paired != nil {
		owners := make([]hostruntime.RecoveryOwnerClaim, len(evidence.Owners))
		for i, e := range evidence.Owners {
			owners[i] = e.Owner
		}
		if _, _, ok := c.Paired.Index(owners); !ok {
			return nil, ErrConflict
		}
	}
	body, err := json.Marshal(c)
	if err != nil || len(body) > 4<<20 {
		return nil, ErrConflict
	}
	return body, nil
}
