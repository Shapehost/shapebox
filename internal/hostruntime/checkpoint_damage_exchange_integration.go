//go:build integration

package hostruntime

import (
	"context"
	"io"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// RequestDamageInspectionFixture exercises the actual challenge and signature
// checks from the database fixture. It has no fleet or store access.
func RequestDamageInspectionFixture(ctx context.Context, public, node, generation, id, sha string, fetch func(context.Context, string) (io.ReadCloser, error)) (CheckpointDamageInspection, executiongrant.Grant, error) {
	return (damageInspectionTarget{public, node, generation, id, sha}).requestDamageInspection(ctx, fetch)
}

// ReceiveCleanupInspectionFixture checks a real database issuer's response
// without exposing any owner lock, journal or fleet to the integration test.
func ReceiveCleanupInspectionFixture(ctx context.Context, t CleanupDamageTarget, public, challenge, first, previous string, fetch func(context.Context, string) (io.ReadCloser, error)) (CleanupInspection, error) {
	return receiveCleanupInspection(ctx, t, public, challenge, first, previous, fetch)
}
