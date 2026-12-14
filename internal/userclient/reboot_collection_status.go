package userclient

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"regexp"

	"github.com/shapehost/shapebox/internal/machines"
)

var rebootCollectionID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// RebootCollectionStatus reads the current outcome directly. An admission
// cached by rebootMutation cannot tell whether storage collection finished.
func (c *Client) RebootCollectionStatus(ctx context.Context, project, machine, operation string) (machines.RebootCollectionStatus, error) {
	var empty, result machines.RebootCollectionStatus
	if !identifier.MatchString(project) || !rebootCollectionID.MatchString(machine) || !rebootCollectionID.MatchString(operation) {
		return empty, errors.New("invalid reboot collection identifiers")
	}
	path := "/v1/projects/" + project + "/machines/" + machine + "/reboot-collect/" + operation
	raw, _, err := c.request(ctx, path, "GET", nil, true)
	if err != nil {
		return empty, err
	}
	if jsonv2.Unmarshal(raw, &result, jsonv2.RejectUnknownMembers(true)) != nil ||
		result.ProjectID != project || result.MachineID != machine || result.OperationID != operation ||
		(result.Status != "running" && result.Status != "succeeded") {
		return empty, errors.New("invalid reboot collection status response")
	}
	return result, nil
}
