package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// damageInspectionTarget is selected locally before requesting a grant.
// A valid signature for a different fence on this node is insufficient.
type damageInspectionTarget struct {
	public, node, generation string
	checkpointID, fenceSHA   string
}

// The response must support Close concurrently with Read and unblock a
// pending read on Close. The fetch itself must respect the context.
// One invocation owns one challenge. The transport receives the challenge
// but never a continuation it can invoke twice. A failed or late response
// ends the exchange and a retry must start with a fresh challenge.
type fetchDamageInspection func(context.Context, string) (io.ReadCloser, error)

func (target damageInspectionTarget) requestDamageInspection(ctx context.Context, fetch fetchDamageInspection) (CheckpointDamageInspection, executiongrant.Grant, error) {
	var zero CheckpointDamageInspection
	var empty executiongrant.Grant
	if ctx == nil || fetch == nil || target.public == "" || target.node == "" || !digestPattern.MatchString(target.generation) || !operationPattern.MatchString(target.checkpointID) || !digestPattern.MatchString(target.fenceSHA) {
		return zero, empty, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, empty, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return zero, empty, err
	}
	challenge := hex.EncodeToString(nonce[:])
	raw, err := readInspectionResponse(ctx, challenge, fetch, DamageInspectionMaxBytes)
	if err != nil {
		return zero, empty, err
	}
	c, g, err := decodeDamageInspection(raw)
	if err != nil || c.Challenge != challenge || c.Fence.Command.Resume().Manifest.CheckpointID != target.checkpointID || c.Fence.SHA256() != target.fenceSHA ||
		c.VerifyGrant(target.public, target.node, target.generation, challenge, g, time.Now().UTC()) != nil {
		return zero, empty, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return zero, empty, err
	}
	if !time.Now().Before(g.Payload.ExpiresAt) {
		return zero, empty, executiongrant.ErrInvalid
	}
	return c, g, nil
}

func readInspectionResponse(ctx context.Context, challenge string, fetch fetchDamageInspection, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := fetch(ctx, challenge)
	if err != nil {
		if body != nil {
			_ = body.Close()
		}
		return nil, err
	}
	if body == nil {
		return nil, ErrInvalid
	}
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if stop() {
		if closeErr := body.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, ErrInvalid
	}
	return raw, nil
}
