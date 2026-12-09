package userclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
)

type ExecJobInput = machines.ExecJobInput

type execJobRequestIdentity struct {
	Version     int    `json:"version"`
	Kind        string `json:"kind"`
	Origin      string `json:"origin"`
	UserID      string `json:"user_id"`
	Project     string `json:"project"`
	Machine     string `json:"machine"`
	Key         string `json:"key"`
	InputSHA256 string `json:"input_sha256"`
}

// ExecJobStart admits a long-running guest job. Like Exec, the request name is
// bound locally to an opaque key and an input digest only; an exact retry
// must resupply the same private input and returns the same job.
func (c *Client) ExecJobStart(ctx context.Context, name, project, machine string, input ExecJobInput) (json.RawMessage, error) {
	if err := c.authenticated(); err != nil {
		return nil, err
	}
	if !identifier.MatchString(name) || !identifier.MatchString(project) || !identifier.MatchString(machine) {
		return nil, errors.New("request, project and machine identifiers required")
	}
	// The protocol ceiling is checked here; the server enforces its configured
	// (possibly lower) maximum runtime.
	if input.Validate(guestexecjob.MaxRuntimeCeiling) != nil {
		return nil, errors.New("invalid exec job input")
	}
	input.Env = append([]string{}, input.Env...)
	sort.Strings(input.Env)
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > guestexecjob.MaxCommandBytes {
		return nil, errors.New("exec job input exceeds bound")
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	file := "request-exec-job-" + name + ".json"
	var saved execJobRequestIdentity
	err = c.store.read(file, &saved)
	if errors.Is(err, os.ErrNotExist) {
		if err = c.store.requestBudget(); err != nil {
			return nil, err
		}
		var key [32]byte
		if _, err = rand.Read(key[:]); err != nil {
			return nil, err
		}
		saved = execJobRequestIdentity{Version: 1, Kind: "guest_exec_job", Origin: c.cfg.Origin, UserID: c.session.UserID, Project: project, Machine: machine, Key: "exec-job-" + hex.EncodeToString(key[:]), InputSHA256: hash}
		if err = c.store.write(file, saved); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if saved.Version != 1 || saved.Kind != "guest_exec_job" || saved.Origin != c.cfg.Origin || saved.UserID != c.session.UserID || saved.Project != project || saved.Machine != machine || saved.InputSHA256 != hash || len(saved.Key) != 73 {
		return nil, errors.New("request name is already bound to different exec job inputs or identity")
	}
	body, err := json.Marshal(struct {
		Key string `json:"key"`
		ExecJobInput
	}{saved.Key, input})
	if err != nil {
		return nil, errors.New("invalid exec job input")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/exec-jobs", "POST", body, true)
	if err != nil {
		return nil, err
	}
	var response struct {
		Job      machines.ExecJobRecord `json:"job"`
		Replayed bool                   `json:"replayed"`
	}
	if json.Unmarshal(data, &response) != nil || !guestexecjob.ValidID(response.Job.ID) || response.Job.ProjectID != project || response.Job.MachineID != machine {
		return nil, errors.New("invalid exec job admission binding")
	}
	return data, nil
}

func validJobRecord(data json.RawMessage, project, machine, id string) error {
	var r machines.ExecJobRecord
	if json.Unmarshal(data, &r) != nil || r.ID != id || r.ProjectID != project || r.MachineID != machine {
		return errors.New("invalid exec job binding")
	}
	switch r.State {
	case guestexecjob.StatePending, guestexecjob.StateRunning:
	default:
		if !guestexecjob.Terminal(r.State) {
			return errors.New("invalid exec job state")
		}
	}
	if o := r.Observation; o != nil && (o.JobID != id || o.CommandSHA256 != r.CommandSHA256 || len(o.Stdout) > guestexecjob.MaxTailBytes || len(o.Stderr) > guestexecjob.MaxTailBytes) {
		return errors.New("invalid exec job observation")
	}
	return nil
}

// ExecJobStatus returns the job's latest recorded state and output tails.
func (c *Client) ExecJobStatus(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !guestexecjob.ValidID(id) {
		return nil, errors.New("project, machine and job identifiers required")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/exec-jobs/"+id, "GET", nil, true)
	if err != nil {
		return nil, err
	}
	return data, validJobRecord(data, project, machine, id)
}

// ExecJobCancel requests cancellation; it is idempotent.
func (c *Client) ExecJobCancel(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !guestexecjob.ValidID(id) {
		return nil, errors.New("project, machine and job identifiers required")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/exec-jobs/"+id+"/cancel", "POST", []byte(`{}`), true)
	if err != nil {
		return nil, err
	}
	return data, validJobRecord(data, project, machine, id)
}

// WaitExecJob polls until the job reaches a final state. Transport failures,
// 429 and 5xx answers are retried; the job itself never depends on the poll.
func (c *Client) WaitExecJob(ctx context.Context, project, machine, id string, interval time.Duration) (json.RawMessage, error) {
	if interval < time.Second || interval > 30*time.Second {
		return nil, errors.New("exec job poll interval must be 1s..30s")
	}
	for {
		data, err := c.ExecJobStatus(ctx, project, machine, id)
		if err == nil {
			var r machines.ExecJobRecord
			json.Unmarshal(data, &r)
			if guestexecjob.Terminal(r.State) {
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
