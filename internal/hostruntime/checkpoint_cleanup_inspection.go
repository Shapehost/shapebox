package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// CleanupInspection binds one read to the exact suspension and delete.
// Its signature has no authority over the cleanup executor.
type CleanupInspection struct {
	Target            CleanupDamageTarget
	Challenge         string
	IssuedAt          time.Time
	ExpiresAt         time.Time
	PreviousChallenge string `json:"previous_challenge,omitempty"`
}

func (q CleanupInspection) SHA256() string {
	if q.PreviousChallenge != "" && (!operationPattern.MatchString(q.PreviousChallenge) || q.PreviousChallenge == q.Challenge) || !q.Target.Valid() || !operationPattern.MatchString(q.Challenge) ||
		!checkpointTime(q.IssuedAt) || !checkpointTime(q.ExpiresAt) ||
		q.IssuedAt.Before(q.Target.Suspended.CompletedAt) || !q.ExpiresAt.After(q.IssuedAt) || q.ExpiresAt.Sub(q.IssuedAt) > 30*time.Second {
		return ""
	}
	return checkpointPrelaunchHash("shapebox/checkpoint-cleanup-inspection/v1", q)
}

// GrantSHA256 binds a continuation to the durable first marker as well
// as its immediate predecessor. Keep the stored inspection digest stable
// so previously recorded samples remain readable.
func (q CleanupInspection) GrantSHA256(first string) string {
	digest := q.SHA256()
	if digest == "" || !operationPattern.MatchString(first) || (q.PreviousChallenge == "") != (first == q.Challenge) {
		return ""
	}
	if q.PreviousChallenge == "" {
		return digest
	}
	return checkpointPrelaunchHash("shapebox/checkpoint-cleanup-continuation/v1", struct{ FirstChallenge, InspectionSHA256 string }{first, digest})
}

func (q CleanupInspection) VerifyGrant(public, node, generation, challenge, first string, g executiongrant.Grant, now time.Time) error {
	c := q.Target.Cleanup
	hash := q.GrantSHA256(first)
	if hash == "" || node != c.NodeID || generation != c.NodeGenerationSHA256 || challenge != q.Challenge ||
		!q.IssuedAt.Equal(g.Payload.IssuedAt) || !q.ExpiresAt.Equal(g.Payload.ExpiresAt) || now.Before(q.IssuedAt) || !now.Before(q.ExpiresAt) {
		return executiongrant.ErrInvalid
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.CheckpointCleanupInspectionScope, hash, node, generation, c.OperationID, now)
}

// Only the signed grant crosses the wire. Rebuild the inspection from
// the target and nonce already pinned by the helper before contacting
// the issuer. Never take either identity from the response.
func receiveCleanupInspection(ctx context.Context, t CleanupDamageTarget, public, challenge, first, previous string, fetch fetchDamageInspection) (CleanupInspection, error) {
	var zero CleanupInspection
	if ctx == nil || fetch == nil || public == "" || !t.Valid() || !operationPattern.MatchString(challenge) {
		return zero, ErrInvalid
	}
	// A stalled issuer must not monopolize the owner lock. The durable
	// hold survives cancellation and a response that arrives too late.
	ctx, cancel := context.WithTimeout(ctx, executiongrant.CheckpointMaxLifetime)
	defer cancel()
	raw, err := readInspectionResponse(ctx, challenge, fetch, damageInspectionGrantMaxBytes)
	if err != nil {
		return zero, err
	}
	var g executiongrant.Grant
	if json.Unmarshal(raw, &g) != nil {
		return zero, ErrInvalid
	}
	canonical, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrInvalid
	}
	q := CleanupInspection{Target: t, Challenge: challenge, PreviousChallenge: previous, IssuedAt: g.Payload.IssuedAt, ExpiresAt: g.Payload.ExpiresAt}
	c := t.Cleanup
	if q.VerifyGrant(public, c.NodeID, c.NodeGenerationSHA256, challenge, first, g, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return q, nil
}
