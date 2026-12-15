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
type teardownSignedReview struct{ Body, Signature []byte }

var reviewIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Validate the full scope before the combined review reads audit history
// or sends the first challenge to the independent witness.
func (scope teardownReviewScope) valid() bool {
	return scope.Schema != "" && reviewIdentity.MatchString(scope.Actor) && reviewIdentity.MatchString(scope.NodeID) &&
		commandHash.MatchString(scope.GenerationSHA256) && commandHash.MatchString(scope.InstallPlanSHA256) &&
		commandHash.MatchString(scope.Challenge) && commandID.MatchString(scope.QualificationChallengeID) &&
		scope.Snapshot != 0 && scope.Key != [ed25519.PublicKeySize]byte{}
}

// reviewTeardown is private and offline. The signer is a trusted internal
// operation, never an output channel. Only disclose after checking both the
// external review scope and the full database projection again.
func (s *Store) reviewTeardown(ctx context.Context, source teardownReviewSource, sign teardownReviewSigner, clock func() time.Time) (*teardownSignedReview, error) {
	if ctx == nil || source == nil || sign == nil || clock == nil {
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
		if assignmentReviewExpired(ctx) {
			return nil, ErrConflict
		}
		evidence, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil {
			return nil, err
		}
		if !evidence.Generation.ValidQualificationGeneration() || evidence.Generation.SHA256() != scope.GenerationSHA256 {
			return nil, ErrConflict
		}
		c := teardownproof.Claims{
			Kind: teardownproof.Kind, Actor: scope.Actor, NodeID: scope.NodeID, Generation: evidence.Generation,
			InstallPlanSHA256: scope.InstallPlanSHA256, Challenge: scope.Challenge, Snapshot: scope.Snapshot,
			QualificationChallengeID: scope.QualificationChallengeID, QualificationReceiptSHA256: evidence.QualificationReceiptSHA256,
			IssuedAt: start.Unix(), ExpiresAt: deadline, Paired: evidence.Paired,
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
	if current != scope {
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
