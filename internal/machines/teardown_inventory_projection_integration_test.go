//go:build integration

package machines

import (
	"context"
	"database/sql"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const teardownFixtureQualificationID = "cccccccccccccccccccccccccccccccc"

// Only tests derive their initial pin from the isolated fixture database.
func teardownFixtureSchema(ctx context.Context, s *Store) string {
	var schema string
	if err := s.db.QueryRowContext(ctx, "SELECT pg_catalog.current_schema()").Scan(&schema); err != nil {
		panic(err)
	}
	return schema
}

func (s *Store) teardownEvidence(ctx context.Context, schema, actor, node, generation, qualificationID string) (*teardownInventoryEvidence, error) {
	scope := teardownReviewScope{Schema: schema, Actor: actor, NodeID: node, GenerationSHA256: generation, QualificationChallengeID: qualificationID}
	return s.teardownEvidenceSnapshot(ctx, scope, verifiedAssignmentHead{}, nil)
}

// Project the independent validation steps for transactional corruption tests.
// teardownOwnerCandidates retains the owner-only projection used during review.
func (s *Store) teardownOwnerCandidates(ctx context.Context, actor, node, generation string) ([]hostruntime.RecoveryOwnerClaim, error) {
	return s.teardownCandidatesAt(ctx, actor, node, generation, teardownFixtureQualificationID)
}

func (s *Store) teardownCandidatesAt(ctx context.Context, actor, node, generation, challenge string) ([]hostruntime.RecoveryOwnerClaim, error) {
	evidence, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), actor, node, generation, challenge)
	if err != nil {
		return nil, err
	}
	owners := make([]hostruntime.RecoveryOwnerClaim, len(evidence.Owners))
	for i, e := range evidence.Owners {
		owners[i] = e.Owner
	}
	return owners, nil
}

func teardownDeletedOwners(ctx context.Context, tx *sql.Tx, node string, g hostruntime.HostGeneration, owners []hostruntime.RecoveryOwnerClaim) error {
	return new(teardownInventoryEvidence).teardownDeletedOwners(ctx, tx, node, g, owners)
}

// Without verified snapshot evidence only an ordinary create is eligible.
func teardownOrdinaryDeletion(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string) error {
	return teardownOwnerDeletion(ctx, tx, owner, node, generation, 0, hostruntime.RecoveryRestoreBinding{})
}

func teardownOwnerDeletion(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string, captures int, fork hostruntime.RecoveryRestoreBinding) error {
	return new(teardownInventoryEvidence).teardownOwnerDeletion(ctx, tx, owner, node, generation, captures, fork)
}

func teardownCheckpointDeletion(ctx context.Context, tx *sql.Tx, owner hostruntime.RecoveryOwnerClaim, node, generation string) error {
	return new(teardownInventoryEvidence).teardownCheckpointDeletion(ctx, tx, owner, node, generation, nil)
}
