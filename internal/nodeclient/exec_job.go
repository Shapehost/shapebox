package nodeclient

import (
	"context"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
)

// RuntimeExecJob performs one job control action through the local helper.
type RuntimeExecJob func(ctx context.Context, socket, action string, command guestexecjob.Command, grant executiongrant.Grant) (guestexecjob.Observation, error)

func (c *Client) SetRuntimeExecJob(f RuntimeExecJob) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runtimeExecJob = f
}

// errExecJobStep marks a single job's failed step. It is retried on the next
// regular poll without backing off the whole worker.
var errExecJobStep = errors.New("exec job step incomplete")

// execJobInterval is how often the worker polls the control plane for job
// work; each running job is observed at most once per poll.
var execJobInterval = 2 * time.Second

// ReconcileExecJobs drives every active job assigned to this node one step:
// start, observe or cancel, as the control plane asks, then reports the
// helper's observation. It keeps no durable state of its own: the control
// plane holds desired state and the helper's root-owned journal makes start
// one-shot. A restarted agent, a relay reconnect or a node certificate
// rotation therefore resumes from the next poll without affecting any job;
// each request snapshots the current TLS identity (execPost).
func (c *Client) ReconcileExecJobs(ctx context.Context) error {
	c.execJobMu.Lock()
	defer c.execJobMu.Unlock()
	c.mu.Lock()
	open := c.lock != nil
	node := c.state.NodeID
	helper, socket := c.runtimeExecJob, c.cfg.HelperSocket
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	if helper == nil {
		return errors.New("exec job helper unavailable")
	}
	var next struct {
		Jobs []machines.ExecJobWork `json:"jobs"`
	}
	if e := c.execPost(ctx, "/v1/nodes/exec-jobs/next", struct{}{}, &next); e != nil {
		return e
	}
	if len(next.Jobs) > guestexecjob.MaxActivePerNode {
		return errors.New("exec job work exceeds bound")
	}
	var failed error
	for _, work := range next.Jobs {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := c.stepExecJob(ctx, node, socket, helper, work); e != nil {
			// One job's failure never blocks the others; it is retried next poll.
			failed = errExecJobStep
		}
	}
	return failed
}

func (c *Client) stepExecJob(ctx context.Context, node, socket string, helper RuntimeExecJob, work machines.ExecJobWork) error {
	command := work.Command
	if command.Validate() != nil || command.NodeID != node || !guestexecjob.ValidAction(work.Action) {
		return errors.New("invalid assigned exec job")
	}
	hash, _ := command.SHA256()
	o, e := c.execJobAction(ctx, socket, helper, work.Action, command, hash)
	if e != nil {
		return e
	}
	// Host-side backstop for the guest's hard runtime: a job still running
	// past its bound plus slack is canceled even if nobody asked.
	limit := command.MaxRuntimeMS + (guestexecjob.CancelGrace + guestexecjob.ObservationSlack).Milliseconds()
	if o.State == guestexecjob.StateRunning && o.ElapsedMS > limit && work.Action != guestexecjob.ActionCancel {
		if canceled, e := c.execJobAction(ctx, socket, helper, guestexecjob.ActionCancel, command, hash); e == nil {
			o = canceled
		}
	}
	var result machines.ExecJobReportResult
	if e = c.execPost(ctx, "/v1/nodes/exec-jobs/report", map[string]any{"job_id": command.JobID, "command_sha256": hash, "observation": o}, &result); e != nil {
		return e
	}
	if result.JobID != command.JobID {
		return errors.New("invalid exec job report binding")
	}
	return nil
}

// execJobAction authorizes one action and performs it through the helper. A
// start the control plane refuses as unauthorized is reported as a typed
// rejection: the helper was never called, so nothing ran.
func (c *Client) execJobAction(ctx context.Context, socket string, helper RuntimeExecJob, action string, command guestexecjob.Command, hash string) (guestexecjob.Observation, error) {
	var grant executiongrant.Grant
	e := c.execPost(ctx, "/v1/nodes/exec-jobs/authorize", map[string]string{"job_id": command.JobID, "command_sha256": hash, "action": action}, &grant)
	if e != nil {
		var request *RequestError
		if action == guestexecjob.ActionStart && errors.As(e, &request) && request.Status == 403 {
			return guestexecjob.Refusal(command, guestexecjob.StateRejected, guestexecjob.ErrorUnauthorized, time.Now())
		}
		return guestexecjob.Observation{}, e
	}
	p := grant.Payload
	if p.Scope != executiongrant.ExecJobScope(action) || p.ExecOperationID != command.JobID || p.CommandSHA256 != hash || p.OperationID != command.StartOperationID || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGenerationSHA256 || !time.Now().Before(p.ExpiresAt) {
		return guestexecjob.Observation{}, errors.New("invalid exec job grant binding")
	}
	end := time.Now().Add(20 * time.Second)
	if p.ExpiresAt.Before(end) {
		end = p.ExpiresAt
	}
	run, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	o, e := helper(run, socket, action, command, grant)
	if e != nil {
		return guestexecjob.Observation{}, errors.New("exec job helper reply unavailable; retrying by observation")
	}
	if o.ValidateFor(command) != nil {
		return guestexecjob.Observation{}, errors.New("invalid exec job helper observation")
	}
	return o, nil
}

// RunExecJobWorker owns no lifecycle locks. Its caller must cancel and join it
// before closing Client. Retry reporting carries no private data.
func (c *Client) RunExecJobWorker(ctx context.Context, onRetry func()) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		e := c.ReconcileExecJobs(ctx)
		wait := execJobInterval
		if e != nil {
			if ctx.Err() != nil {
				return
			}
			if onRetry != nil {
				onRetry()
			}
			if !errors.Is(e, errExecJobStep) {
				if backoff > wait {
					wait = backoff
				}
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		} else {
			backoff = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
