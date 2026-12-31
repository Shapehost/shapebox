package userclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type operatorRequest struct {
	Version int             `json:"version"`
	Origin  string          `json:"origin"`
	UserID  string          `json:"user_id"`
	Action  string          `json:"action"`
	Target  string          `json:"target"`
	Spec    json.RawMessage `json:"spec"`
	Key     string          `json:"key"`
}

func (c *Client) operatorKey(name, action, target string, spec json.RawMessage) (string, error) {
	return c.boundOperatorKey(name, action, target, spec, true)
}

func (c *Client) boundOperatorKey(name, action, target string, spec json.RawMessage, create bool) (string, error) {
	if e := c.authenticated(); e != nil {
		return "", e
	}
	if !identifier.MatchString(name) {
		return "", errors.New("stable request name required")
	}
	file := "request-operator-" + name + ".json"
	var saved operatorRequest
	e := c.store.read(file, &saved)
	if errors.Is(e, os.ErrNotExist) {
		if !create {
			return "", errors.New("original operator request required")
		}
		if e = c.store.requestBudget(); e != nil {
			return "", e
		}
		var key [16]byte
		if _, e = rand.Read(key[:]); e != nil {
			return "", e
		}
		saved = operatorRequest{1, c.cfg.Origin, c.session.UserID, action, target, spec, hex.EncodeToString(key[:])}
		if e = c.store.write(file, saved); e != nil {
			return "", e
		}
	} else if e != nil {
		return "", e
	}
	if saved.Version != 1 || saved.Origin != c.cfg.Origin || saved.UserID != c.session.UserID || saved.Action != action || saved.Target != target || !bytes.Equal(saved.Spec, spec) || !recoveryNode.MatchString(saved.Key) {
		return "", errors.New("operator request name is bound to different inputs or identity")
	}
	return saved.Key, nil
}

func decodeOperatorSpec(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > 65536 || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return errors.New("operator specification must be 1..65536 bytes")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return errors.New("invalid operator specification")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("invalid trailing operator specification")
	}
	return nil
}

// ConfigureOperator uses only the existing authenticated administrator endpoints.
// Every invocation reaches the server for current authorization; no cached success
// bypasses revocation. Keyed registrations retain exact request identities.
func (c *Client) ConfigureOperator(ctx context.Context, name, action, target string, raw []byte) (json.RawMessage, error) {
	var spec any
	path := ""
	keyed := false
	switch action {
	case "artifact-policy-register":
		value := new(struct {
			Pool      string                       `json:"pool"`
			Artifacts hostruntime.RuntimeArtifacts `json:"artifacts"`
		})
		if e := decodeOperatorSpec(raw, value); e != nil {
			return nil, e
		}
		if !value.Artifacts.Valid() || value.Pool == "" || len(value.Pool) > 128 {
			return nil, errors.New("invalid artifact policy")
		}
		spec = value
		path = "/v1/node-artifact-policies"
		keyed = true
	case "template-register":
		value := new(machines.TemplateSpec)
		if e := decodeOperatorSpec(raw, value); e != nil {
			return nil, e
		}
		spec = value
		path = "/v1/machine-templates"
		keyed = true
	case "node-capacity-set":
		if !identifier.MatchString(target) {
			return nil, errors.New("node ID required")
		}
		value := new(machines.Capacity)
		if e := decodeOperatorSpec(raw, value); e != nil {
			return nil, e
		}
		spec = value
		path = "/v1/node-capacities/" + target
	case "project-quota-set":
		if !identifier.MatchString(target) {
			return nil, errors.New("project ID required")
		}
		value := new(machines.Quota)
		if e := decodeOperatorSpec(raw, value); e != nil {
			return nil, e
		}
		spec = value
		path = "/v1/project-quotas/" + target
	default:
		return nil, errors.New("unsupported operator command")
	}
	if keyed && target != "" {
		return nil, errors.New("registration does not accept a target ID")
	}
	canonical, _ := json.Marshal(spec)
	key, e := c.operatorKey(name, action, target, canonical)
	if e != nil {
		return nil, e
	}
	body := canonical
	if action == "template-register" {
		body, _ = json.Marshal(map[string]any{"key": key, "spec": spec})
	} else if action == "artifact-policy-register" {
		var object map[string]any
		json.Unmarshal(canonical, &object)
		object["key"] = key
		body, _ = json.Marshal(object)
	}
	response, _, e := c.request(ctx, path, "POST", body, true)
	if e != nil {
		return nil, e
	}
	if action == "node-capacity-set" || action == "project-quota-set" || len(response) == 0 {
		return json.RawMessage(`{"applied":true}`), nil
	}
	return response, nil
}

func (c *Client) OperatorInventory(ctx context.Context, resource string) (json.RawMessage, error) {
	path := ""
	switch resource {
	case "nodes":
		return c.allNodes(ctx)
	case "artifact-policies":
		path = "/v1/node-artifact-policies"
	default:
		return nil, errors.New("unsupported operator inventory")
	}
	raw, _, e := c.request(ctx, path, "GET", nil, true)
	return raw, e
}

// NodeMaintenancePlan reads the administrator-only drain/upgrade assessment
// for one node. It never mutates CP or node state.
func (c *Client) NodeMaintenancePlan(ctx context.Context, node string) (json.RawMessage, error) {
	if !maintenanceNodeID.MatchString(node) {
		return nil, errors.New("invalid node ID")
	}
	raw, _, e := c.request(ctx, "/v1/nodes/"+node+"/maintenance-plan", "GET", nil, true)
	return raw, e
}

// SetNodeMaintenanceMode applies one typed administrator maintenance
// transition (compare-and-set from the current mode). Leaving maintenance is
// not offered here; it needs current capacity evidence.
func (c *Client) SetNodeMaintenanceMode(ctx context.Context, node, from, to string) (json.RawMessage, error) {
	if !maintenanceNodeID.MatchString(node) || !maintenanceModes[from] || !maintenanceModes[to] || to == "active" || from == to {
		return nil, errors.New("invalid node maintenance transition")
	}
	body, e := json.Marshal(map[string]string{"from": from, "to": to})
	if e != nil {
		return nil, e
	}
	raw, _, e := c.request(ctx, "/v1/nodes/"+node+"/maintenance-mode", "POST", body, true)
	var api *APIError
	if errors.As(e, &api) && api.Status == 409 && api.Reason == machines.NodeCapacityUnset {
		// R8 drill 2 (D6): say why, and what records a cordon instead. The
		// wrapped *APIError keeps its status, code and reason.
		return nil, fmt.Errorf("%w: the node has no capacity row, so it already takes no placement; node-capacity-set with \"maintenance\": true records it in maintenance", e)
	}
	return raw, e
}

var maintenanceModes = map[string]bool{"active": true, "draining": true, "cordoned": true}

var maintenanceNodeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

type EnrollmentTicket struct {
	ID             string    `json:"id"`
	Pool           string    `json:"pool"`
	ReservedNodeID string    `json:"reserved_node_id,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// IssueEnrollment stores the bearer token as the raw protected ticket consumed
// by node-agent. Only safe metadata is returned to CLI output.
func (c *Client) IssueEnrollment(ctx context.Context, name, pool string, ttl int, output string) (EnrollmentTicket, error) {
	var zero EnrollmentTicket
	if pool == "" || len(pool) > 128 || ttl < 60 || ttl > 3600 || !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return zero, errors.New("invalid enrollment ticket request")
	}
	store, e := openStorage(filepath.Dir(output))
	if e != nil {
		return zero, e
	}
	defer store.close()
	filename := filepath.Base(output)
	if filename == ".lock" || filename == "." || filename == ".." {
		return zero, errors.New("invalid ticket output")
	}
	var existing json.RawMessage
	if e = store.read(filename, &existing); !os.IsNotExist(e) {
		return zero, errors.New("ticket output already exists or is unsafe")
	}
	spec, _ := json.Marshal(map[string]any{"pool": pool, "ttl_seconds": ttl})
	key, e := c.operatorKey(name, "enrollment-ticket", output, spec)
	if e != nil {
		return zero, e
	}
	body, _ := json.Marshal(map[string]any{"pool": pool, "ttl_seconds": ttl, "key": key})
	raw, _, e := c.request(ctx, "/v1/node-enrollments", "POST", body, true)
	if e != nil {
		return zero, e
	}
	var response struct {
		EnrollmentTicket
		Token     string `json:"token"`
		Available bool   `json:"token_available"`
	}
	if json.Unmarshal(raw, &response) != nil || !recoveryNode.MatchString(response.ID) || (response.ReservedNodeID != "" && !recoveryNode.MatchString(response.ReservedNodeID)) || response.Pool != pool || !response.ExpiresAt.After(time.Now()) || !response.Available || len(response.Token) < 16 || len(response.Token) > 4096 {
		if recoveryNode.MatchString(response.ID) && !response.Available {
			// The ticket ID is not a credential. Naming it lets the operator cancel
			// the ticket whose one-time token reply was lost.
			return zero, errors.New("enrollment ticket " + response.ID + " token unavailable (first reply lost?); cancel it with `shapebox user enrollment-ticket-cancel --ticket " + response.ID + " --reason issuance_reply_lost`, then issue a fresh request")
		}
		return zero, errors.New("enrollment ticket unavailable; preserve state and explicitly issue a fresh request if the first reply was lost")
	}
	tokenBytes, tokenErr := base64.RawURLEncoding.DecodeString(response.Token)
	if tokenErr != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != response.Token {
		return zero, errors.New("invalid enrollment ticket response")
	}
	if e = writePrivateTicketBytes(store, filename, []byte(response.Token+"\n")); e != nil {
		return zero, e
	}
	return response.EnrollmentTicket, nil
}
