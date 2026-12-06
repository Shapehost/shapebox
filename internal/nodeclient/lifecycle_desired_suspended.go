package nodeclient

import (
	"log/slog"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
)

const (
	// desiredSuspendedRunningAfter is how long a runtime may stay running
	// under desired 'suspended' before the node logs it. A suspend's
	// discovery lasts one minute and its grant 30 seconds; CKP-105's
	// 'suspending' alert uses the same five minutes.
	desiredSuspendedRunningAfter = 5 * time.Minute
	// desiredSuspendedRunningLogInterval spaces out repeats of that log for
	// one operation and desired revision.
	desiredSuspendedRunningLogInterval = 30 * time.Minute
)

// desiredSuspendedRunning is when the node first saw one operation running
// under one desired 'suspended' revision, and when it last logged that. It
// only rate-limits a log; it is never authority.
type desiredSuspendedRunning struct {
	revision int64
	since    time.Time
	logged   time.Time
}

// noteDesiredSuspended records a lifecycle pass that found desired
// 'suspended' (CKP-111). The node takes no action in that state: the typed
// checkpoint protocol owns it. A runtime that is still running well after the
// suspend admission means the suspend has not reached the helper, for
// example a discovery that expired before the node took it, which node
// delivery then skips until the client refreshes or cancels it. That is
// logged as lifecycle_desired_suspended_runtime_running once the runtime has
// been seen running for desiredSuspendedRunningAfter under the same desired
// revision, then at most every desiredSuspendedRunningLogInterval. An absent
// runtime (refused resume, cold recovery) is a settled state and is not
// logged. Takes mu.
func (c *Client) noteDesiredSuspended(command machines.Command, desired machines.DesiredState, running bool) {
	now := time.Now()
	c.mu.Lock()
	if !running {
		delete(c.desiredSuspendedRunning, command.OperationID)
		c.mu.Unlock()
		return
	}
	if c.desiredSuspendedRunning == nil {
		c.desiredSuspendedRunning = map[string]desiredSuspendedRunning{}
	}
	seen, ok := c.desiredSuspendedRunning[command.OperationID]
	if !ok || seen.revision != desired.DesiredRevision {
		seen = desiredSuspendedRunning{revision: desired.DesiredRevision, since: now}
	}
	age := now.Sub(seen.since)
	log := age >= desiredSuspendedRunningAfter && (seen.logged.IsZero() || now.Sub(seen.logged) >= desiredSuspendedRunningLogInterval)
	if log {
		seen.logged = now
	}
	c.desiredSuspendedRunning[command.OperationID] = seen
	c.mu.Unlock()
	if log {
		slog.Warn("lifecycle_desired_suspended_runtime_running", "operation_id", command.OperationID, "machine_id", command.MachineID, "desired_revision", desired.DesiredRevision, "running_seconds", int64(age/time.Second))
	}
}

// pruneDesiredSuspendedRunning forgets operations that are no longer in the
// command inbox. Called with mu held.
func (c *Client) pruneDesiredSuspendedRunning(commands map[string]machines.Command) {
	for id := range c.desiredSuspendedRunning {
		if _, ok := commands[id]; !ok {
			delete(c.desiredSuspendedRunning, id)
		}
	}
}
