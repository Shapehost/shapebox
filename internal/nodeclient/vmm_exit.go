package nodeclient

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const (
	// vmmExitReportTimeout bounds the best-effort CP report of a dead VMM,
	// so a slow CP never delays the report pass.
	vmmExitReportTimeout = 5 * time.Second
	// vmmExitRetryInterval spaces out a report whose CP answer was
	// retryable (transport error, 429 or 5xx). Any other answer (recorded,
	// a 4xx including a REV_S3 CP's 403/404, or an undecodable reply) is
	// never sent again for the same operation and class in this process.
	vmmExitRetryInterval = 10 * time.Minute
)

// vmmExitAttempt is the last report of one operation's VMM exit (guarded by
// lifecycleMu). It only suppresses repeats; it is never authority.
type vmmExitAttempt struct {
	class   string
	outcome string
	status  int
	done    bool
	at      time.Time
}

// SetVMMExitObserver installs a diagnostic counter for first observations
// of a classified exit. Called under lifecycleMu, the callback must not
// block or call back into the client. A nil observer disables reporting to it.
func (c *Client) SetVMMExitObserver(observe func(string)) {
	c.setLifecycleHook(func() { c.observeVMMExit = observe })
}

// reportVMMExit carries the helper's typed VMM exit class (INS-04/INS-39) of
// the node's own runtime into the node journal and the CP record (INS-40).
// Both observation paths call it on a failed helper lookup: the runtime
// report pass (ReconcileRuntimes) and lifecycle reconciliation
// (reconcileOwnedAssignment), sharing one deduplication record.
// lookupErr is the helper's lookup refusal; only a valid class from the
// optional X-Shapebox-VMM-Exit header is used, so a REV_S3 helper (no
// header) reports nothing. It never changes what the report pass does: the
// caller keeps the lookup error, and nothing here restarts, stops, recovers
// or releases anything.
//
// Each operation and class is journaled and sent once. A CP without the
// route (REV_S3) answers 403 invalid_origin (its browser router) or 404;
// that answer, a 400, a 403 or a 409 is logged once and never retried. Only
// a transport error, a 429 or a 5xx is retried, at most every
// vmmExitRetryInterval, and logged again only when its outcome changes.
// Called with lifecycleMu held.
func (c *Client) reportVMMExit(ctx context.Context, command machines.Command, lookupErr error) {
	class, ok := hostruntime.VMMExitClassOf(lookupErr)
	if !ok {
		return
	}
	if c.vmmExits == nil {
		c.vmmExits = map[string]vmmExitAttempt{}
	}
	now := time.Now()
	last, seen := c.vmmExits[command.OperationID]
	if seen && last.class == class && (last.done || now.Sub(last.at) < vmmExitRetryInterval) {
		return
	}
	if !seen || last.class != class {
		if c.observeVMMExit != nil {
			c.observeVMMExit(class)
		}
		slog.Info("persistent_vmm_exit_observed", "operation_id", command.OperationID, "machine_id", command.MachineID, "class", class)
	}
	report := machines.VMMExitReport{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Class: class}
	attempt := vmmExitAttempt{class: class, outcome: "recorded", done: true, at: now}
	if !report.Valid() {
		attempt.outcome = "invalid"
	} else {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vmmExitReportTimeout)
		var reply struct {
			Recorded bool `json:"recorded"`
		}
		e := c.post(ctx, "/v1/nodes/commands/vmm-exit", report, &reply, true)
		cancel()
		var refused *RequestError
		switch {
		case e == nil && reply.Recorded:
		case e == nil:
			attempt.outcome = "not_recorded"
		case errors.As(e, &refused) && refused.Retryable:
			attempt.outcome, attempt.status, attempt.done = "retry", refused.Status, false
		case errors.As(e, &refused):
			attempt.outcome, attempt.status = "not_recorded", refused.Status
			if refused.Status == 404 {
				attempt.outcome = "unsupported"
			}
		default:
			// An undecodable or oversized answer is not retried either.
			attempt.outcome = "not_recorded"
		}
	}
	c.vmmExits[command.OperationID] = attempt
	if seen && last.class == class && last.outcome == attempt.outcome && last.status == attempt.status {
		return
	}
	// The status tells a REV_S3 CP's 403 invalid_origin apart from nothing;
	// the caller's own refusals (403 unauthorized, 409 conflict) show the
	// same way. Only the fixed outcome and status are logged.
	if attempt.status != 0 {
		slog.Info("persistent_vmm_exit_report", "operation_id", command.OperationID, "class", class, "outcome", attempt.outcome, "status", attempt.status)
		return
	}
	slog.Info("persistent_vmm_exit_report", "operation_id", command.OperationID, "class", class, "outcome", attempt.outcome)
}

// pruneVMMExits forgets operations that are no longer in the command inbox.
// Called with lifecycleMu held.
func (c *Client) pruneVMMExits(commands map[string]machines.Command) {
	for id := range c.vmmExits {
		if _, ok := commands[id]; !ok {
			delete(c.vmmExits, id)
		}
	}
}
