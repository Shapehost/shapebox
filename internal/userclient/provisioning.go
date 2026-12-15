package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/auth"
)

// Provision accepts a typed bounded JSON object. Only non-secret metadata enters
// operatorKey's durable record; passwords are sent once and are never cached.
func (c *Client) Provision(ctx context.Context, name, action, project, user string, raw []byte) (json.RawMessage, error) {
	var input struct {
		Email    string `json:"email,omitempty"`
		Name     string `json:"name,omitempty"`
		OwnerID  string `json:"owner_id,omitempty"`
		Role     string `json:"role,omitempty"`
		Password string `json:"password,omitempty"`
	}
	if e := decodeOperatorSpec(raw, &input); e != nil {
		return nil, e
	}
	spec := auth.ProvisionSpec{Email: input.Email, Name: input.Name, OwnerID: input.OwnerID, Role: input.Role}
	path := ""
	serverAction := ""
	switch action {
	case "user-create":
		path = "/v1/admin/users"
		serverAction = "user.create"
	case "project-create":
		path = "/v1/admin/projects"
		serverAction = "project.create"
	case "user-disable":
		if !recoveryNode.MatchString(user) || project != "" {
			return nil, errors.New("user ID required")
		}
		path = "/v1/admin/users/" + user + "/disable"
		serverAction = "user.disable"
		if input.Email != "" || input.Name != "" || input.OwnerID != "" || input.Role != "" {
			return nil, errors.New("user-disable accepts an empty object")
		}
	case "member-set", "member-remove":
		if !recoveryNode.MatchString(project) || !recoveryNode.MatchString(user) {
			return nil, errors.New("project and user IDs required")
		}
		path = "/v1/admin/projects/" + project + "/members/" + user
		serverAction = "member.set"
		if action == "member-remove" {
			path += "/remove"
			serverAction = "member.remove"
		}
	default:
		return nil, errors.New("unsupported provisioning command")
	}
	if action != "member-set" && action != "member-remove" && action != "user-disable" && (project != "" || user != "") {
		return nil, errors.New("unexpected provisioning target")
	}
	if action != "user-create" && input.Password != "" {
		return nil, errors.New("password is only accepted for user creation")
	}
	metadata, _ := json.Marshal(spec)
	key, e := c.operatorKey(name, "provision."+serverAction, path, metadata)
	if e != nil {
		return nil, e
	}
	body, _ := json.Marshal(map[string]any{"key": key, "spec": spec, "password": input.Password})
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}

// ValidProvisionCursor accepts a single user or project ID.
func ValidProvisionCursor(after string) bool {
	return recoveryNode.MatchString(after)
}

// ProvisionInventory reads the first page.
func (c *Client) ProvisionInventory(ctx context.Context, action, project string) (json.RawMessage, error) {
	return c.ProvisionInventoryPage(ctx, action, project, "")
}

// ProvisionInventoryPage returns one page after the supplied ID. If truncated,
// pass the last entry's ID with the same action and project to continue.
func (c *Client) ProvisionInventoryPage(ctx context.Context, action, project, after string) (json.RawMessage, error) {
	path := ""
	switch action {
	case "admin-users":
		path = "/v1/admin/users"
	case "admin-projects":
		path = "/v1/admin/projects"
	case "project-members":
		if !recoveryNode.MatchString(project) {
			return nil, errors.New("project ID required")
		}
		path = "/v1/admin/projects/" + project + "/members"
	default:
		return nil, errors.New("unsupported provisioning inventory")
	}
	if action != "project-members" && project != "" {
		return nil, errors.New("unexpected project")
	}
	if after != "" {
		if !ValidProvisionCursor(after) {
			return nil, errors.New("invalid provisioning inventory cursor")
		}
		path += "?after=" + after
	}
	result, _, e := c.request(ctx, path, "GET", nil, true)
	return result, e
}
