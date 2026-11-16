package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type TransitionPolicyInput struct {
	Pool   string                                 `json:"pool"`
	Policy hostruntime.CheckpointTransitionPolicy `json:"policy"`
}
type TransitionPreparationInput struct {
	PolicyID         string                                   `json:"policy_id"`
	ArtifactPolicyID string                                   `json:"artifact_policy_id"`
	Evidence         hostruntime.CheckpointTransitionEvidence `json:"evidence"`
}

// Transition requests persist idempotency identity, never cached authorization.
func (c *Client) ApproveCheckpointTransitionPolicy(ctx context.Context, name string, raw []byte) (json.RawMessage, error) {
	var in TransitionPolicyInput
	if err := decodeOperatorSpec(raw, &in); err != nil {
		return nil, err
	}
	if !identifier.MatchString(in.Pool) || !in.Policy.Valid() {
		return nil, errors.New("invalid transition policy")
	}
	return c.transitionSubmit(ctx, name, "checkpoint-transition-policy-approve", "/v1/checkpoint-transition-policies", in)
}
func (c *Client) PrepareCheckpointTransition(ctx context.Context, name, project, machine string, raw []byte) (json.RawMessage, error) {
	var in TransitionPreparationInput
	if err := decodeOperatorSpec(raw, &in); err != nil {
		return nil, err
	}
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) || !recoveryNode.MatchString(in.PolicyID) || !recoveryNode.MatchString(in.ArtifactPolicyID) || !in.Evidence.Valid() {
		return nil, errors.New("invalid transition preparation")
	}
	return c.transitionSubmit(ctx, name, "checkpoint-transition-prepare", "/v1/projects/"+project+"/machines/"+machine+"/checkpoint-transition-prepare", in)
}
func (c *Client) transitionSubmit(ctx context.Context, name, action, path string, spec any) (json.RawMessage, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	key, err := c.operatorKey(name, action, path, raw)
	if err != nil {
		return nil, err
	}
	var body map[string]json.RawMessage
	if err = json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	body["key"], _ = json.Marshal(key)
	raw, err = json.Marshal(body)
	if err != nil {
		return nil, err
	}
	result, _, err := c.request(ctx, path, "POST", raw, true)
	return result, err
}
func (c *Client) RevokeCheckpointTransitionPolicy(ctx context.Context, id string) (json.RawMessage, error) {
	if !recoveryNode.MatchString(id) {
		return nil, errors.New("transition policy identity required")
	}
	result, _, err := c.request(ctx, "/v1/checkpoint-transition-policies/"+id+"/revoke", "POST", []byte(`{}`), true)
	return result, err
}
