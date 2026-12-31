package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/shapehost/shapebox/internal/auth"
)

// Read membership fields by exact name and value before encoding/json can
// fold field names, normalize escapes or silently keep the last duplicate.
func decodeMemberSpec(raw []byte, set bool) (auth.ProvisionSpec, error) {
	var fields map[string]string
	if err := decodeOperatorSpec(raw, &fields); err != nil {
		return auth.ProvisionSpec{}, err
	}
	if bytes.IndexByte(raw, '\\') >= 0 || !uniqueKeys(raw) {
		return auth.ProvisionSpec{}, errors.New("membership fields must be literal and unique")
	}
	var spec auth.ProvisionSpec
	for key, role := range fields {
		switch role {
		case "owner", "admin", "operator", "viewer":
		case "absent":
			if key != "expected_role" {
				return auth.ProvisionSpec{}, errors.New("absent is only valid for expected_role")
			}
		default:
			return auth.ProvisionSpec{}, errors.New("invalid membership role")
		}
		switch key {
		case "role":
			spec.Role = role
		case "expected_role":
			spec.ExpectedRole = auth.ExpectedRole(role)
		default:
			return auth.ProvisionSpec{}, errors.New("unexpected membership field")
		}
	}
	if set != (spec.Role != "") {
		return auth.ProvisionSpec{}, errors.New("role required for member-set and forbidden for member-remove")
	}
	return spec, nil
}

// Provision accepts a typed bounded JSON object. Only non-secret metadata enters
// operatorKey's durable record; passwords are sent once and are never cached.
func (c *Client) Provision(ctx context.Context, name, action, project, user string, raw []byte) (json.RawMessage, error) {
	lookup := action == "member-set-receipt" || action == "member-remove-receipt"
	if lookup {
		action = strings.TrimSuffix(action, "-receipt")
	}
	var input struct {
		Email    string `json:"email,omitempty"`
		Name     string `json:"name,omitempty"`
		OwnerID  string `json:"owner_id,omitempty"`
		Password string `json:"password,omitempty"`
	}
	var spec auth.ProvisionSpec
	if action == "member-set" || action == "member-remove" {
		var err error
		spec, err = decodeMemberSpec(raw, action == "member-set")
		if err != nil {
			return nil, err
		}
	} else {
		if e := decodeOperatorSpec(raw, &input); e != nil {
			return nil, e
		}
		spec = auth.ProvisionSpec{Email: input.Email, Name: input.Name, OwnerID: input.OwnerID}
	}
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
		if input.Email != "" || input.Name != "" || input.OwnerID != "" {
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
	if lookup {
		key, err := c.boundOperatorKey(name, "provision."+serverAction, path, metadata, false)
		if err != nil {
			return nil, err
		}
		body, _ := json.Marshal(map[string]any{"key": key, "action": serverAction, "spec": spec})
		route := "/v1/admin/projects/" + project + "/members/" + user + "/receipt"
		data, _, err := c.request(ctx, route, "POST", body, true)
		if err != nil {
			return nil, err
		}
		return membershipReceiptResponse(data, serverAction, project, user, spec.Role)
	}
	key, e := c.operatorKey(name, "provision."+serverAction, path, metadata)
	if e != nil {
		return nil, e
	}
	body, _ := json.Marshal(map[string]any{"key": key, "spec": spec, "password": input.Password})
	result, _, e := c.request(ctx, path, "POST", body, true)
	return result, e
}

func membershipReceiptResponse(data []byte, action, project, user, role string) (json.RawMessage, error) {
	var receipt auth.ProvisionReceipt
	if !uniqueKeys(data) || decodeOperatorSpec(data, &receipt) != nil || !recoveryNode.MatchString(receipt.ID) ||
		receipt.CreatedAt.IsZero() || receipt.Action != action || receipt.ProjectID != project ||
		receipt.UserID != user || receipt.Role != role {
		return nil, errors.New("invalid membership receipt")
	}
	return json.Marshal(receipt)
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
