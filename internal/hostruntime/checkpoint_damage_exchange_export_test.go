package hostruntime

import (
	"context"
	"io"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Let external tests use transitiontest without a production import cycle.
func RequestDamageInspectionForTest(ctx context.Context, public, node, generation, id, sha string, fetch func(context.Context, string) (io.ReadCloser, error)) (CheckpointDamageInspection, executiongrant.Grant, error) {
	return (damageInspectionTarget{public, node, generation, id, sha}).requestDamageInspection(ctx, fetch)
}
