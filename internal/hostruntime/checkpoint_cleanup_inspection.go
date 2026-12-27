package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// CleanupInspection binds one read to the exact suspension and delete.
// Its signature has no authority over the cleanup executor.
type CleanupInspection struct {
	Target    CleanupDamageTarget
	Challenge string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func (q CleanupInspection) SHA256() string {
	if !q.Target.Valid() || !operationPattern.MatchString(q.Challenge) ||
		!checkpointTime(q.IssuedAt) || !checkpointTime(q.ExpiresAt) ||
		q.IssuedAt.Before(q.Target.Suspended.CompletedAt) || !q.ExpiresAt.After(q.IssuedAt) || q.ExpiresAt.Sub(q.IssuedAt) > 30*time.Second {
		return ""
	}
	return checkpointPrelaunchHash("shapebox/checkpoint-cleanup-inspection/v1", q)
}

func (q CleanupInspection) VerifyGrant(public, node, generation, challenge string, g executiongrant.Grant, now time.Time) error {
	c := q.Target.Cleanup
	hash := q.SHA256()
	if hash == "" || node != c.NodeID || generation != c.NodeGenerationSHA256 || challenge != q.Challenge ||
		!q.IssuedAt.Equal(g.Payload.IssuedAt) || !q.ExpiresAt.Equal(g.Payload.ExpiresAt) || now.Before(q.IssuedAt) || !now.Before(q.ExpiresAt) {
		return executiongrant.ErrInvalid
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.CheckpointCleanupInspectionScope, hash, node, generation, c.OperationID, now)
}
