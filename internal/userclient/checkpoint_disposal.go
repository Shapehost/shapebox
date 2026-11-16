package userclient

import (
	"context"
	"encoding/json"
	"errors"
)

// DisposeCheckpointResume requests server-authorized disposal of one completed
// retirement. The stable local request persists identity, never authority or proof.
func (c *Client) DisposeCheckpointResume(ctx context.Context, name, project, machine, retirement string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) || !recoveryNode.MatchString(retirement) {
		return nil, errors.New("project, machine and retirement operation identities required")
	}
	spec := struct {
		Retirement string `json:"retirement_operation_id"`
	}{retirement}
	canonical, _ := json.Marshal(spec)
	path := "/v1/projects/" + project + "/machines/" + machine + "/checkpoint-resume-dispose"
	key, e := c.operatorKey(name, "checkpoint-resume-dispose", path, canonical)
	if e != nil {
		return nil, e
	}
	body, _ := json.Marshal(struct {
		Key        string `json:"key"`
		Retirement string `json:"retirement_operation_id"`
	}{key, retirement})
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}
func (c *Client) CheckpointResumeDisposal(ctx context.Context, project, machine, operation string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !recoveryNode.MatchString(machine) || !recoveryNode.MatchString(operation) {
		return nil, errors.New("project, machine and disposal operation identities required")
	}
	result, _, e := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/checkpoint-resume-disposals/"+operation, "GET", nil, true)
	return result, e
}
