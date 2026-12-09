package userclient

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/machines"
)

// RepairOrdinaryResumeRecovery always contacts the authenticated server, including
// exact replay after a previous successful response. It never caches authority.
func (c *Client) RepairOrdinaryResumeRecovery(ctx context.Context, name, project, machine string, raw []byte) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) {
		return nil, errors.New("project and machine identities required")
	}
	var input machines.OrdinaryResumeRecoveryRepairAdmission
	if e := decodeOperatorSpec(raw, &input); e != nil {
		return nil, e
	}
	if !recoveryNode.MatchString(input.RecoveryOperationID) || !recoveryHash.MatchString(input.RecoveryCommandSHA256) || !recoveryHash.MatchString(input.PriorExecutionSHA256) || (input.PriorRepairID != "" && !recoveryNode.MatchString(input.PriorRepairID)) {
		return nil, errors.New("invalid explicit repair selectors")
	}
	canonical, e := json.Marshal(input)
	if e != nil {
		return nil, errors.New("invalid recovery input")
	}
	path := "/v1/projects/" + project + "/machines/" + machine + "/checkpoint-ordinary-resume-recovery-repair"
	key, e := c.operatorKey(name, "checkpoint-ordinary-resume-recovery-repair", path, canonical)
	if e != nil {
		return nil, e
	}
	body, e := json.Marshal(struct {
		Key string `json:"key"`
		machines.OrdinaryResumeRecoveryRepairAdmission
	}{key, input})
	if e != nil {
		return nil, errors.New("invalid recovery request")
	}
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}
