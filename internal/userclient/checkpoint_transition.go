package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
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

// SubmitCheckpointTransition delivers an explicit typed lifecycle admission.
// Repair inputs may contain historical authority as evidence. These admissions
// do not execute it; protected helper delivery is a separate installed command.
func (c *Client) SubmitCheckpointTransition(ctx context.Context, name, project, target, action string, raw []byte) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(target) {
		return nil, errors.New("invalid transition target")
	}
	var spec any
	checkpointTarget := false
	switch action {
	case "checkpoint-transition-resume":
		var in struct {
			PreparationID string `json:"preparation_id"`
		}
		if decodeOperatorSpec(raw, &in) != nil || !recoveryNode.MatchString(in.PreparationID) {
			return nil, errors.New("invalid transition preparation identity")
		}
		spec = in
	case "checkpoint-transition-cancel":
		// G18: the exact admitted command and the explicit acknowledgement
		// that it is closed without ever running.
		var in struct {
			CheckpointID           string `json:"checkpoint_id"`
			CommandSHA256          string `json:"command_sha256"`
			AcknowledgeClosedUnrun bool   `json:"acknowledge_closed_unrun"`
		}
		if decodeOperatorSpec(raw, &in) != nil || !recoveryNode.MatchString(in.CheckpointID) || !recoveryHash.MatchString(in.CommandSHA256) {
			return nil, errors.New("invalid transition cancellation request")
		}
		if !in.AcknowledgeClosedUnrun {
			return nil, errors.New("transition cancellation requires acknowledge_closed_unrun: true")
		}
		spec = in
	case "checkpoint-transition-terminal":
		var in struct {
			Kind           string                                  `json:"kind"`
			Expected       checkpoint.TransitionOwnership          `json:"expected_ownership"`
			Unacknowledged *hostruntime.TransitionLaunchedIdentity `json:"unacknowledged,omitempty"`
		}
		if decodeOperatorSpec(raw, &in) != nil || (in.Kind != "never_launched" && in.Kind != "dead_exit") {
			return nil, errors.New("invalid transition terminal request")
		}
		spec = in
	case "checkpoint-transition-repair", "checkpoint-transition-no-delivery":
		var in struct {
			Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
			Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
		}
		if decodeOperatorSpec(raw, &in) != nil || in.Authority.Version != 1 || !in.Authority.Execution.Valid() {
			return nil, errors.New("invalid transition repair request")
		}
		spec = in
	case "checkpoint-transition-ambiguous":
		var in struct {
			Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
			Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
			Prepared  hostruntime.PersistentOwnership              `json:"prepared"`
		}
		if decodeOperatorSpec(raw, &in) != nil || in.Authority.Version != 1 || !in.Authority.Execution.Valid() {
			return nil, errors.New("invalid ambiguous transition request")
		}
		spec = in
	case "checkpoint-transition-disposal", "checkpoint-transition-ambiguous-disposal", "checkpoint-transition-predecessor-disposal":
		// The field name is the HTTP contract's: the server decodes
		// {key, terminal_operation_id} and rejects unknown fields.
		var in struct {
			TerminalID string `json:"terminal_operation_id"`
		}
		if decodeOperatorSpec(raw, &in) != nil || !recoveryNode.MatchString(in.TerminalID) {
			return nil, errors.New("invalid transition retirement identity")
		}
		spec = in
	case "checkpoint-transition-cleanup", "checkpoint-transition-collect":
		var in struct{}
		if decodeOperatorSpec(raw, &in) != nil {
			return nil, errors.New("unexpected transition cleanup fields")
		}
		spec = in
		checkpointTarget = action == "checkpoint-transition-collect"
	case "checkpoint-transition-ownership-observation":
		var in struct{}
		if name != "" || decodeOperatorSpec(raw, &in) != nil {
			return nil, errors.New("ownership observation is a fresh challenge without a request key")
		}
		result, _, err := c.request(ctx, "/v1/projects/"+project+"/checkpoints/"+target+"/transition-ownership-observation", "POST", []byte(`{}`), true)
		return result, err
	default:
		return nil, errors.New("unsupported transition admission")
	}
	path := "/v1/projects/" + project + "/machines/" + target + "/" + action
	if checkpointTarget {
		path = "/v1/projects/" + project + "/checkpoints/" + target + "/transition-collect"
	}
	return c.transitionSubmit(ctx, name, action, path, spec)
}
