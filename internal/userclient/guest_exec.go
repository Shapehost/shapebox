package userclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/execidentity"
	"os"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

type ExecInput = machines.ExecInput

type execRequestIdentity struct {
	Window      int64  `json:"request_window_unix,omitempty"`
	Terminal    bool   `json:"terminal,omitempty"`
	Version     int    `json:"version"`
	Kind        string `json:"kind"`
	Origin      string `json:"origin"`
	UserID      string `json:"user_id"`
	Project     string `json:"project"`
	Machine     string `json:"machine"`
	Key         string `json:"key"`
	InputSHA256 string `json:"input_sha256"`
}

// Exec retains only opaque request identity and a digest, never command inputs
// or output. An exact retry requires resupplying the same private JSON input.
func (c *Client) Exec(ctx context.Context, name, project, machine string, input ExecInput) (json.RawMessage, error) {
	if err := c.authenticated(); err != nil {
		return nil, err
	}
	if !identifier.MatchString(name) || !identifier.MatchString(project) || !identifier.MatchString(machine) {
		return nil, errors.New("request, project and machine identifiers required")
	}
	// Validate caller-controlled execution fields using the shared command
	// policy before binding a request name or transmitting anything. Internal
	// assignment fields are placeholders; the server validates the final full
	// envelope once it resolves the actual node and incarnation metadata.
	issued := time.Unix(1, 0).UTC()
	const opaqueID = "00000000000000000000000000000000"
	const opaqueHash = opaqueID + opaqueID
	candidate := guestexec.Command{Version: 1, ExecID: opaqueID, ProjectID: project,
		MachineID: machine, AssignmentID: opaqueID, StartOperationID: opaqueID,
		StartCommandSHA256: opaqueHash, NodeID: "n", NodeGenerationSHA256: opaqueHash,
		MachineGeneration: 1, AssignmentEpoch: 1, Argv: input.Argv, Env: input.Env,
		Cwd: input.Cwd, TimeoutMS: input.TimeoutMS, MaxOutputBytes: input.MaxOutputBytes,
		IssuedAt: issued, ExpiresAt: issued.Add(guestexec.CommandLifetime)}
	if candidate.Validate() != nil {
		return nil, errors.New("invalid bounded exec input")
	}
	input.Env = append([]string{}, input.Env...)
	sort.Strings(input.Env)
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > guestexec.MaxCommandBytes {
		return nil, errors.New("exec input exceeds bound")
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	file := "request-exec-" + name + ".json"
	var saved execRequestIdentity
	readErr := c.store.read(file, &saved)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	var window int64
	if readErr != nil || saved.Version != 1 {
		window, err = execidentity.Parse(name)
		if err != nil {
			return nil, err
		}
	}
	if window != 0 {
		floor, e := c.store.compactExecRequests(time.Now())
		if e != nil {
			return nil, e
		}
		if !execidentity.ValidAt(window, floor, time.Now(), false) {
			return nil, errors.New("exec request identity expired; outcome must not be retried with a new identity")
		}
	}
	err = readErr
	if errors.Is(err, os.ErrNotExist) {
		if window != 0 && !execidentity.ValidAt(window, 0, time.Now(), true) {
			return nil, errors.New("exec request admission window expired")
		}
		if err = c.store.requestBudget(); err != nil {
			return nil, err
		}
		var key [32]byte
		if _, err = rand.Read(key[:]); err != nil {
			return nil, err
		}
		saved = execRequestIdentity{Version: 1, Kind: "guest_exec", Origin: c.cfg.Origin, UserID: c.session.UserID, Project: project, Machine: machine, Key: hex.EncodeToString(key[:]), InputSHA256: hash}
		if window != 0 {
			saved.Version = 2
			saved.Window = window
			saved.Key = fmt.Sprintf("exec-v2-%010d-%s", window, saved.Key)
		}
		if err = c.store.write(file, saved); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	rawKey := saved.Key
	if window != 0 {
		if parsed, e := execidentity.Parse(saved.Key); e != nil || parsed != window || len(saved.Key) != 83 {
			return nil, errors.New("invalid saved expiring identity")
		}
		rawKey = saved.Key[len(saved.Key)-64:]
	}
	key, err := hex.DecodeString(rawKey)
	if err != nil || len(key) != 32 || hex.EncodeToString(key) != rawKey || saved.Window != window || (window == 0 && saved.Version != 1) || (window != 0 && saved.Version != 2) || saved.Kind != "guest_exec" || saved.Origin != c.cfg.Origin || saved.UserID != c.session.UserID || saved.Project != project || saved.Machine != machine || saved.InputSHA256 != hash {
		return nil, errors.New("request name is already bound to different exec inputs or identity")
	}
	body, err := json.Marshal(struct {
		Key string `json:"key"`
		ExecInput
	}{saved.Key, input})
	if err != nil {
		return nil, errors.New("invalid exec input")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/exec", "POST", body, true)
	if err != nil {
		return nil, err
	}
	var response struct {
		Exec     machines.ExecRecord `json:"exec"`
		Replayed bool                `json:"replayed"`
	}
	if json.Unmarshal(data, &response) != nil || response.Exec.ID == "" || response.Exec.ProjectID != project || response.Exec.MachineID != machine {
		return nil, errors.New("invalid exec admission binding")
	}
	c.execFile = file
	c.execID = response.Exec.ID
	return data, nil
}
func (c *Client) ExecResult(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !identifier.MatchString(id) {
		return nil, errors.New("project, machine and exec identifiers required")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/exec/"+id, "GET", nil, true)
	if err != nil {
		return nil, err
	}
	var r machines.ExecRecord
	if json.Unmarshal(data, &r) != nil || r.ID != id || r.ProjectID != project || r.MachineID != machine {
		return nil, errors.New("invalid exec result binding")
	}
	switch r.Status {
	case "pending", "completed", "unknown", "rejected", "expired":
	default:
		return nil, errors.New("invalid exec status")
	}
	if r.Result != nil && (r.Result.ExecID != id || r.Result.CommandSHA256 != r.CommandSHA256 || len(r.Result.Stdout)+len(r.Result.Stderr) > guestexec.MaxOutputBytes) {
		return nil, errors.New("invalid private exec result")
	}
	return data, nil
}
func (c *Client) WaitExec(ctx context.Context, project, machine, id string, interval time.Duration) (json.RawMessage, error) {
	if interval < time.Second || interval > 30*time.Second {
		return nil, errors.New("exec poll interval must be 1s..30s")
	}
	for {
		data, err := c.ExecResult(ctx, project, machine, id)
		if err == nil {
			var r machines.ExecRecord
			json.Unmarshal(data, &r)
			if (r.Status == "completed" || r.Status == "rejected") && c.execID == id && c.execFile != "" {
				var saved execRequestIdentity
				if e := c.store.read(c.execFile, &saved); e != nil {
					return nil, e
				}
				if saved.Version == 2 {
					saved.Terminal = true
					if e := c.store.write(c.execFile, saved); e != nil {
						return nil, e
					}
				}
			}
			if r.Status != "pending" {
				return data, nil
			}
		} else {
			var api *APIError
			if !errors.Is(err, errReadTransport) && !(errors.As(err, &api) && (api.Status == 429 || api.Status >= 500)) {
				return nil, err
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
