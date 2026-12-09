package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

// AssembleTransitionEvidence uses the configured installed helper and exact
// enrolled identity. Caller input cannot supply generation preimages.
func (c *Client) AssembleTransitionEvidence(ctx context.Context, q hostruntime.TransitionEvidenceRequest, assemble func(context.Context, string, hostruntime.TransitionEvidenceRequest) (hostruntime.CheckpointTransitionEvidence, error)) (hostruntime.CheckpointTransitionEvidence, error) {
	// Serialized with lifecycle commands, as before; mu is not held across the
	// helper call.
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	node := c.nodeID()
	if c.lock == nil || c.cfg.ExpectedNodeID == "" || c.cfg.ExpectedNodeID != node || q.NodeID != node || c.cfg.HelperSocket == "" || assemble == nil || !q.Valid() {
		return hostruntime.CheckpointTransitionEvidence{}, errors.New("installed evidence identity required")
	}
	e, err := assemble(ctx, c.cfg.HelperSocket, q)
	if err == nil && !q.Matches(e) {
		err = errors.New("helper evidence mismatch")
	}
	return e, err
}
func (c *Client) AcceptTransitionPreparation(ctx context.Context, id, hash string) (machines.TransitionPreparation, error) {
	var zero machines.TransitionPreparation
	valid := func(s string, n int) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == n && hex.EncodeToString(b) == s
	}
	if !valid(id, 16) || !valid(hash, 32) {
		return zero, errors.New("exact preparation and evidence hash required")
	}
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	node := c.nodeID()
	if c.lock == nil || c.cfg.ExpectedNodeID == "" || c.cfg.ExpectedNodeID != node {
		return zero, errors.New("installed node identity required")
	}
	var response struct {
		Preparation         machines.TransitionPreparation `json:"preparation"`
		ExecutionAuthorized *bool                          `json:"execution_authorized"`
	}
	in := struct {
		PreparationID  string `json:"preparation_id"`
		EvidenceSHA256 string `json:"evidence_sha256"`
	}{id, hash}
	if err := c.post(ctx, "/v1/nodes/checkpoints/transition-preparation-accept", in, &response, true); err != nil {
		return zero, err
	}
	p := response.Preparation
	if response.ExecutionAuthorized == nil || *response.ExecutionAuthorized || p.ID != id || p.Evidence.NodeID != node || p.Evidence.SHA256() != hash || p.AcceptedAt == nil || p.AcceptedAt.IsZero() || p.AcceptedAt.After(time.Now().UTC().Add(5*time.Second)) || !p.AcceptedAt.Before(p.ExpiresAt) {
		return zero, errors.New("transition preparation response mismatch")
	}
	return p, nil
}
