package userclient

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/machines"
)

// DisposeOrdinaryResume always contacts the authenticated server, including
// exact replay after a previous successful response. It never caches authority.
func (c *Client) DisposeOrdinaryResume(ctx context.Context, name, project, machine string, raw []byte) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) {
		return nil, errors.New("project and machine identities required")
	}
	var input machines.OrdinaryResumeDisposalAdmission
	if e := decodeOperatorSpec(raw, &input); e != nil {
		return nil, e
	}
	if !recoveryNode.MatchString(input.RecoveryOperationID) || !recoveryHash.MatchString(input.HelperSHA256) {
		return nil, errors.New("exact recovery operation and disposal helper required")
	}
	canonical, e := json.Marshal(input)
	if e != nil {
		return nil, errors.New("invalid recovery input")
	}
	path := "/v1/projects/" + project + "/machines/" + machine + "/checkpoint-ordinary-resume-dispose"
	key, e := c.operatorKey(name, "checkpoint-ordinary-resume-dispose", path, canonical)
	if e != nil {
		return nil, e
	}
	body, e := json.Marshal(struct {
		Key string `json:"key"`
		machines.OrdinaryResumeDisposalAdmission
	}{key, input})
	if e != nil {
		return nil, errors.New("invalid recovery request")
	}
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}
