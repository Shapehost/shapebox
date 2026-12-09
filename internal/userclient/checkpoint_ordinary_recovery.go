package userclient

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/machines"
)

// RecoverOrdinaryResume always contacts the authenticated server, including
// exact replay after a previous successful response. It never caches authority.
func (c *Client) RecoverOrdinaryResume(ctx context.Context, name, project, machine string, raw []byte) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) {
		return nil, errors.New("project and machine identities required")
	}
	var input machines.OrdinaryResumeRecoveryAdmission
	if e := decodeOperatorSpec(raw, &input); e != nil {
		return nil, e
	}
	o := input.ExpectedOwnership
	if !recoveryHash.MatchString(input.HistoricalHelperSHA256) || !recoveryHash.MatchString(input.HistoricalProvenanceSHA256) || !recoveryNode.MatchString(o.CheckpointID) || !recoveryHash.MatchString(o.ManifestSHA256) || o.Version != 1 || o.Phase != "resume_claimed" || o.SourceExit == nil || o.Resume == nil || o.Runtime != nil || o.ResumeExit != nil || len(o.RetiredAttempts) != 0 || !recoveryNode.MatchString(input.ResumeOperationID) || !recoveryHash.MatchString(input.ResumeCommandSHA256) || !recoveryHash.MatchString(input.RecoveryHelperSHA256) || input.Prepared.Validate() != nil || input.Launched.Validate(input.Prepared) != nil {
		return nil, errors.New("invalid ordinary resume recovery constraints")
	}
	canonical, e := json.Marshal(input)
	if e != nil {
		return nil, errors.New("invalid recovery input")
	}
	path := "/v1/projects/" + project + "/machines/" + machine + "/checkpoint-ordinary-resume-recover"
	key, e := c.operatorKey(name, "checkpoint-ordinary-resume-recover", path, canonical)
	if e != nil {
		return nil, e
	}
	body, e := json.Marshal(struct {
		Key string `json:"key"`
		machines.OrdinaryResumeRecoveryAdmission
	}{key, input})
	if e != nil {
		return nil, errors.New("invalid recovery request")
	}
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}
