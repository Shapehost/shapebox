package userclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

type rebootRequestState struct {
	Version    int             `json:"version"`
	Origin     string          `json:"origin"`
	UserID     string          `json:"user_id"`
	Path       string          `json:"path"`
	BodySHA256 string          `json:"body_sha256"`
	Response   json.RawMessage `json:"response,omitempty"`
}

func (c *Client) rebootMutation(ctx context.Context, name, path string, body []byte) (json.RawMessage, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if !identifier.MatchString(name) || len(body) > 2*hostruntime.MaxRebootContractBytes {
		return nil, errors.New("invalid recovery mutation")
	}
	sum := sha256.Sum256(body)
	pin := hex.EncodeToString(sum[:])
	file := "request-reboot-" + name + ".json"
	var saved rebootRequestState
	e := c.store.read(file, &saved)
	if os.IsNotExist(e) {
		if e = c.store.requestBudget(); e != nil {
			return nil, e
		}
		saved = rebootRequestState{Version: 1, Origin: c.cfg.Origin, UserID: c.session.UserID, Path: path, BodySHA256: pin}
		if e = c.store.write(file, saved); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	if saved.Version != 1 || saved.Origin != c.cfg.Origin || saved.UserID != c.session.UserID || saved.Path != path || saved.BodySHA256 != pin {
		return nil, errors.New("recovery request identity changed")
	}
	if len(saved.Response) > 0 {
		return saved.Response, nil
	}
	response, _, e := c.request(ctx, path, "POST", body, true)
	if e != nil {
		return nil, e
	}
	saved.Response = response
	if e = c.store.write(file, saved); e != nil {
		return nil, e
	}
	return response, nil
}
func (c *Client) RegisterRebootRoot(ctx context.Context, name string, input machines.RebootRegistration) (json.RawMessage, error) {
	if !input.Registration.ValidFor(input.Graph) {
		return nil, errors.New("invalid root registration")
	}
	raw, e := json.Marshal(input)
	if e != nil {
		return nil, e
	}
	return c.rebootMutation(ctx, name, "/v1/recovery/roots", raw)
}
func (c *Client) RetireRebootMachine(ctx context.Context, name, project, machine, registration string, acknowledged bool) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !identifier.MatchString(registration) || !acknowledged {
		return nil, errors.New("retirement requires exact scope and explicit process loss acknowledgment")
	}
	// The durable user request name is the immutable scoped server key. Changing
	// any selected input under that name is refused before transmission.
	raw, _ := json.Marshal(struct {
		Key          string `json:"key"`
		Registration string `json:"registration_id"`
		Acknowledged bool   `json:"process_state_loss_acknowledged"`
	}{name, registration, true})
	return c.rebootMutation(ctx, name, "/v1/projects/"+project+"/machines/"+machine+"/reboot-retire", raw)
}

// CollectRebootMachine requests typed storage collection of a reboot-retired
// machine. The durable request name is the immutable server key.
func (c *Client) CollectRebootMachine(ctx context.Context, name, project, machine, registration string, acknowledged bool) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !identifier.MatchString(registration) || !acknowledged {
		return nil, errors.New("collection requires exact scope and explicit storage loss acknowledgment")
	}
	raw, _ := json.Marshal(struct {
		Key          string `json:"key"`
		Registration string `json:"registration_id"`
		Acknowledged bool   `json:"storage_loss_acknowledged"`
	}{name, registration, true})
	return c.rebootMutation(ctx, name, "/v1/projects/"+project+"/machines/"+machine+"/reboot-collect", raw)
}

// RepairRebootCollection appends one explicit administrator repair generation.
func (c *Client) RepairRebootCollection(ctx context.Context, name, operation string, generation int) (json.RawMessage, error) {
	if !identifier.MatchString(operation) || generation < 1 || generation > hostruntime.MaxRebootCollectionRepairs {
		return nil, errors.New("repair requires an exact operation and generation")
	}
	raw, _ := json.Marshal(struct {
		Operation  string `json:"operation_id"`
		Generation int    `json:"generation"`
	}{operation, generation})
	return c.rebootMutation(ctx, name, "/v1/recovery/collections/repair", raw)
}
