package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/machines"
	"path/filepath"
	"sort"
	"time"
)

const lifecycleBatchLimit = 32

// ReconcileLifecycle first recovers durable receipts and observes actual helper
// ownership, then fetches current desired state for each assignment. Stored
// commands are identities, never authority to start or stop a runtime.
func (c *Client) ReconcileLifecycle(ctx context.Context) error {
	c.mu.Lock()
	enabled := c.lock != nil && c.cfg.HelperSocket != "" && c.runtimeLookup != nil && c.runtimeStart != nil && c.runtimeAuthorizedStop != nil && c.runtimeDelete != nil
	c.mu.Unlock()
	if !enabled {
		return errors.New("lifecycle reconciliation unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var failures []error
	// One durable delivery per iteration prevents an unbounded command flood from
	// delaying cleanup of existing assignments. Failed ACKs replay next iteration.
	receiveCtx, receiveCancel := context.WithTimeout(ctx, 10*time.Second)
	if _, e := c.ReceiveCommand(receiveCtx); e != nil {
		failures = append(failures, fmt.Errorf("receive assignment: %w", e))
	}
	receiveCancel()
	c.mu.Lock()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	cursor := c.lifecycleCursor
	c.mu.Unlock()
	if e != nil {
		return errors.Join(append(failures, e)...)
	}
	ids := make([]string, 0, len(receipts))
	for id := range receipts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return errors.Join(failures...)
	}
	start := sort.SearchStrings(ids, cursor)
	if start < len(ids) && ids[start] == cursor {
		start++
	}
	if start == len(ids) {
		start = 0
	}
	limit := len(ids)
	if limit > lifecycleBatchLimit {
		limit = lifecycleBatchLimit
	}
	for i := 0; i < limit; i++ {
		if e = ctx.Err(); e != nil {
			failures = append(failures, e)
			break
		}
		id := ids[(start+i)%len(ids)]
		c.mu.Lock()
		c.lifecycleCursor = id
		c.mu.Unlock()
		if e = c.reconcileLifecycleAssignment(ctx, commands[id]); e != nil {
			failures = append(failures, fmt.Errorf("assignment %s: %w", id, e))
		}
	}
	return errors.Join(failures...)
}
func (c *Client) reconcileAssignment(ctx context.Context, command machines.Command) error {
	var desired machines.DesiredState
	c.mu.Lock()
	e := c.post(ctx, "/v1/nodes/commands/desired", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &desired, true)
	c.mu.Unlock()
	if e != nil {
		return e
	}
	if desired.OperationID != command.OperationID || desired.CommandSHA256 != command.SHA256() || desired.MachineID != command.MachineID || desired.AssignmentID != command.AssignmentID || desired.NodeID != command.NodeID || desired.DesiredRevision < 0 {
		return errors.New("invalid desired assignment binding")
	}
	switch desired.DesiredState {
	case "superseded":
		return nil
	case "running":
		// RuntimeCommand consults current helper ownership first and replays terminal
		// history instead of resurrecting a stopped or deleted create operation.
		_, e = c.RuntimeCommand(ctx, command.OperationID, "start")
	case "stopped":
		if !qualificationHex32.MatchString(desired.StopOperationID) {
			return errors.New("missing desired stop operation")
		}
		_, e = c.StopRuntime(ctx, command.OperationID)
	case "deleted":
		if !qualificationHex32.MatchString(desired.DeleteOperationID) {
			return errors.New("missing desired deletion operation")
		}
		_, e = c.DeleteRuntime(ctx, command.OperationID)
	default:
		return errors.New("unknown desired machine state")
	}
	return e
}

func (c *Client) reconcileLifecycleAssignment(ctx context.Context, command machines.Command) error {
	// Each selected assignment gets a short actual-state reconciliation budget.
	// A stalled helper cannot consume the whole tick before unrelated cleanup.
	observeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	e := c.reconcileOwnedAssignment(observeCtx, command)
	cancel()
	if e != nil {
		return e
	}
	return c.reconcileAssignment(ctx, command)
}
func (c *Client) reconcileOwnedAssignment(ctx context.Context, command machines.Command) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return e
	}
	if r, ok := receipts[command.OperationID]; !ok || !validCommandReceipt(r, command) {
		return errors.New("durable assignment receipt missing")
	}
	// A durable stopped proof is already terminal ownership evidence. Recover
	// its control-plane ACK before consulting helper liveness or desired state;
	// an unavailable helper must not strand a completed stop transaction.
	stopped, exists, e := c.readStop(command)
	if e != nil {
		return e
	}
	if exists && stopped.Completion == nil {
		if _, e = c.stopRuntimeLocked(ctx, command); e != nil {
			return e
		}
	}
	deletions, e := c.readDeletions(commands)
	if e != nil {
		return e
	}
	if deletion, ok := deletions[command.OperationID]; ok {
		_, e = c.flushDeletion(ctx, deletion, command)
		return e
	}
	if exists {
		return nil
	}
	reports, e := c.readRuntimeReports(commands)
	if e != nil {
		return e
	}
	if report, ok := reports[command.OperationID]; ok {
		if _, e = c.flushRuntimeReport(ctx, report, command); e != nil {
			return e
		}
	}
	actual, e := c.runtimeLookup(ctx, c.cfg.HelperSocket, command.OperationID)
	if e != nil {
		return e
	}
	if actual == nil {
		return nil
	}
	return c.reportRuntime(ctx, *actual, command)
}
