package userclient

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// ResumeRetirementInput contains comparison constraints, never authority to
// classify missing runtime files. The server and privileged helper verify them.
type ResumeRetirementInput struct {
	ExpectedOwnership          checkpoint.Ownership `json:"expected_ownership"`
	HistoricalHelperSHA256     string               `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string               `json:"historical_provenance_sha256"`
}

// RetireCheckpointResume always contacts the authenticated server, including
// exact replay after a previous successful response. It never caches authority.
func (c *Client) RetireCheckpointResume(ctx context.Context, name, project, machine string, raw []byte) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) {
		return nil, errors.New("project and machine identities required")
	}
	var input ResumeRetirementInput
	if e := decodeOperatorSpec(raw, &input); e != nil {
		return nil, e
	}
	o := input.ExpectedOwnership
	if !recoveryHash.MatchString(input.HistoricalHelperSHA256) || !recoveryHash.MatchString(input.HistoricalProvenanceSHA256) || !recoveryNode.MatchString(o.CheckpointID) || !recoveryHash.MatchString(o.ManifestSHA256) || (o.Version != 1 && o.Version != 2) || o.Phase != "resume_claimed" || o.SourceExit == nil || o.Resume == nil || o.Runtime != nil || o.ResumeExit != nil || len(o.RetiredAttempts) >= checkpoint.MaxRetiredResumeAttempts {
		return nil, errors.New("invalid claimed resume retirement constraints")
	}
	canonical, e := json.Marshal(input)
	if e != nil {
		return nil, errors.New("invalid retirement input")
	}
	path := "/v1/projects/" + project + "/machines/" + machine + "/checkpoint-resume-retire"
	key, e := c.operatorKey(name, "checkpoint-resume-retire", path, canonical)
	if e != nil {
		return nil, e
	}
	body, e := json.Marshal(struct {
		Key string `json:"key"`
		ResumeRetirementInput
	}{key, input})
	if e != nil {
		return nil, errors.New("invalid retirement request")
	}
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}
