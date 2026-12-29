package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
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
	probeBudget := &recoveryProbeBudget{}
	ctx = context.WithValue(ctx, recoveryProbeBudgetKey{}, probeBudget)
	defer cancel()
	// Keep a bounded recovery slot even when ordinary helper lookups consume
	// their full per-assignment timeouts. Parent cancellation still stops both.
	deadline, _ := ctx.Deadline()
	reserve := min(30*time.Second, time.Until(deadline)/4)
	ordinary, ordinaryCancel := context.WithDeadline(ctx, deadline.Add(-reserve))
	defer ordinaryCancel()
	var failures []error
	// One durable delivery per iteration prevents an unbounded command flood from
	// delaying cleanup of existing assignments. Failed ACKs replay next iteration.
	receiveCtx, receiveCancel := context.WithTimeout(ordinary, 10*time.Second)
	if _, e := c.ReceiveCommand(receiveCtx); e != nil {
		failures = append(failures, fmt.Errorf("receive assignment: %w", e))
	}
	receiveCancel()
	c.lifecycleMu.Lock()
	// Accepted recovery owners have no ordinary inbox entry. Replay
	// durable proof even with an empty inbox, without invoking shutdown
	// or consuming the reserved probe budget.
	if c.runtimeDamageStop != nil {
		replay, cancelReplay := context.WithTimeout(ordinary, min(10*time.Second, time.Until(deadline.Add(-reserve))/4))
		if err := c.retryDamageStopsLocked(replay); err != nil {
			failures = append(failures, fmt.Errorf("replay recovery stops: %w", err))
		}
		cancelReplay()
	}
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e == nil {
		c.pruneVMMExits(commands)
	}
	c.lifecycleMu.Unlock()
	c.mu.Lock()
	if e == nil {
		c.pruneDesiredSuspendedRunning(commands)
	}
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
	// Large historical inboxes must not postpone current cleanup behind probes.
	// The bounded CP hint is untrusted until matched to a durable local assignment;
	// reconcileAssignment still obtains fresh stop/delete authority.
	priorityDone := map[string]bool{}
	if len(ids) > lifecycleBatchLimit {
		var hints struct {
			OperationIDs []string `json:"operation_ids"`
		}
		c.mu.Lock()
		after := c.lifecyclePriorityCursor
		c.mu.Unlock()
		hintCtx, hintCancel := context.WithTimeout(ordinary, 10*time.Second)
		hintErr := c.post(hintCtx, "/v1/nodes/commands/lifecycle-priority", map[string]string{"after": after}, &hints, true)
		hintCancel()
		if hintErr == nil && len(hints.OperationIDs) > lifecycleBatchLimit {
			hintErr = errors.New("lifecycle priority exceeds bound")
		}
		seen := map[string]bool{}
		if hintErr == nil {
			for _, id := range hints.OperationIDs {
				command, ok := commands[id]
				receipt, received := receipts[id]
				if !qualificationHex32.MatchString(id) || seen[id] || !ok || !received || !validCommandReceipt(receipt, command) {
					hintErr = errors.New("invalid lifecycle priority assignment")
					break
				}
				seen[id] = true
			}
		}
		if hintErr != nil {
			failures = append(failures, hintErr)
		} else {
			for _, id := range hints.OperationIDs {
				if ordinary.Err() != nil {
					break
				}
				c.mu.Lock()
				c.lifecyclePriorityCursor = id
				c.mu.Unlock()
				priorityDone[id] = true
				priorityCtx, priorityCancel := context.WithTimeout(ordinary, 10*time.Second)
				err := c.reconcileAssignmentMode(priorityCtx, commands[id], true, false)
				priorityCancel()
				if err != nil {
					failures = append(failures, fmt.Errorf("priority assignment %s: %w", id, err))
				}
			}
		}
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
		if e = ordinary.Err(); e != nil {
			failures = append(failures, e)
			break
		}
		id := ids[(start+i)%len(ids)]
		c.mu.Lock()
		c.lifecycleCursor = id
		c.mu.Unlock()
		if priorityDone[id] {
			continue
		}
		if e = c.reconcileLifecycleAssignment(ordinary, commands[id]); e != nil {
			failures = append(failures, fmt.Errorf("assignment %s: %w", id, e))
		}
	}
	// One independently rotating v5 inspection runs after ordinary lifecycle
	// work. Only its failed Inspect can request read-only recovery authority.
	c.mu.Lock()
	probeBudget.target = nextRecoveryProbe(ids, commands, c.checkpointRecoveryCursor, probeBudget.superseded)
	c.checkpointRecoveryCursor = probeBudget.target
	c.mu.Unlock()
	if probeBudget.target != "" && ctx.Err() == nil {
		if err := c.observeFailedCheckpoint(ctx, commands[probeBudget.target]); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
func (c *Client) reconcileAssignment(ctx context.Context, command machines.Command) error {
	return c.reconcileAssignmentMode(ctx, command, false, false)
}

// reconcileAssignmentMode acts on the assignment's current desired state.
// runtimeRunning is whether this pass's helper lookup found the runtime
// running; it is only an observation for the desired-suspended log.
func (c *Client) reconcileAssignmentMode(ctx context.Context, command machines.Command, cleanupOnly, runtimeRunning bool) error {
	ctx = commandContext(ctx, command)
	var desired machines.DesiredState
	e := c.post(ctx, "/v1/nodes/commands/desired", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &desired, true)
	if e != nil {
		return e
	}
	if desired.OperationID != command.OperationID || desired.CommandSHA256 != command.SHA256() || desired.MachineID != command.MachineID || desired.AssignmentID != command.AssignmentID || desired.NodeID != command.NodeID || desired.DesiredRevision < 0 {
		return errors.New("invalid desired assignment binding")
	}
	if desired.DesiredState == "superseded" {
		noteSuperseded(ctx, command.OperationID)
	}
	if cleanupOnly && desired.DesiredState != "stopped" && desired.DesiredState != "deleted" {
		return nil
	}
	switch desired.DesiredState {
	case "superseded", "reboot_fenced":
		return nil
	case "suspended":
		// CKP-111: the typed checkpoint protocol owns this state. Admission sets
		// it before the node's suspend starts, so a running runtime here is in
		// transition; start would resurrect it and no stop was admitted. A
		// runtime still running long after admission is logged, rate-limited.
		c.noteDesiredSuspended(command, desired, runtimeRunning)
		return nil
	case "running":
		prepared, err := c.publicationRestorePrepared(command)
		if err != nil || !prepared {
			return err
		}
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
		e = c.reconcileDesiredDeletion(ctx, command, desired)
	default:
		return errors.New("unknown desired machine state")
	}
	return e
}

func (c *Client) reconcileLifecycleAssignment(ctx context.Context, command machines.Command) error {
	ctx = commandContext(ctx, command)
	// Each selected assignment gets a short actual-state reconciliation budget.
	// A stalled helper cannot consume the whole tick before unrelated cleanup.
	observeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	actual, e := c.reconcileOwnedAssignment(observeCtx, command)
	cancel()
	// A suspended checkpoint is settled, not a failure. As before this
	// change, no desired-state action follows its lookup.
	if suspended, err := suspendedLookup(e, command); suspended || err != nil {
		// CKP-113: the helper's history cannot prove the state of an older op
		// of a checkpoint lineage and refuses its lookup. Such an op is settled
		// only when the CP answers superseded; it gets no action either way.
		var refused *runtimeLookupRefusal
		if errors.As(err, &refused) && c.desiredSuperseded(ctx, command) {
			return nil
		}
		return err
	}
	return c.reconcileAssignmentMode(ctx, command, false, actual != nil && actual.State == "running")
}

// runtimeLookupRefusal marks the helper's "runtime ownership uncertain" answer
// to this pass's own runtime lookup. Its text is the helper's error unchanged.
type runtimeLookupRefusal struct{ err error }

func (e *runtimeLookupRefusal) Error() string { return e.err.Error() }
func (e *runtimeLookupRefusal) Unwrap() error { return e.err }

// helperOwnershipUncertain reports the helper's typed 409 lookup answer.
func helperOwnershipUncertain(err error) bool {
	var refusal interface{ OwnershipUncertain() bool }
	return errors.As(err, &refusal) && refusal.OwnershipUncertain()
}

// desiredSuperseded polls the CP's desired state for command and reports
// whether it is exactly superseded and bound to command. Any failure is false.
func (c *Client) desiredSuperseded(ctx context.Context, command machines.Command) bool {
	var desired machines.DesiredState
	if c.post(ctx, "/v1/nodes/commands/desired", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &desired, true) != nil {
		return false
	}
	if desired.DesiredState != "superseded" || desired.OperationID != command.OperationID || desired.CommandSHA256 != command.SHA256() || desired.MachineID != command.MachineID || desired.AssignmentID != command.AssignmentID || desired.NodeID != command.NodeID || desired.DesiredRevision < 0 {
		return false
	}
	noteSuperseded(ctx, command.OperationID)
	return true
}

// suspendedLookup reports whether e is the helper's typed suspended answer
// for exactly this assignment. Any other error is returned unchanged; a
// suspended answer bound to another command is an error.
func suspendedLookup(e error, command machines.Command) (bool, error) {
	var s *hostruntime.SuspendedRuntimeError
	if !errors.As(e, &s) {
		return false, e
	}
	if s.Runtime.OperationID != command.OperationID || s.Runtime.CommandSHA256 != command.SHA256() {
		return false, errors.New("suspended runtime lookup binding mismatch")
	}
	return true, nil
}

// reconcileOwnedAssignment also returns the helper's lookup answer when the
// pass reached it (nil otherwise).
func (c *Client) reconcileOwnedAssignment(ctx context.Context, command machines.Command) (*hostruntime.PersistentStatus, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return nil, e
	}
	if r, ok := receipts[command.OperationID]; !ok || !validCommandReceipt(r, command) {
		return nil, errors.New("durable assignment receipt missing")
	}
	// Existing deletion work already crossed the control-plane stop gate.
	// Replay it before stop recovery: disks may already be gone, and neither a
	// lost deletion reply nor a completed tombstone requires another helper stop.
	deletions, e := c.readDeletions(commands)
	if e != nil {
		return nil, e
	}
	if deletion, ok := deletions[command.OperationID]; ok {
		_, e = c.flushDeletion(ctx, deletion, command)
		return nil, e
	}
	// Otherwise recover terminal stop proof before helper lookup or desired
	// polling, so an unavailable helper cannot strand its acknowledgement.
	stopped, exists, e := c.readStop(command)
	if e != nil {
		return nil, e
	}
	if exists && stopped.Completion == nil {
		if _, e = c.stopRuntimeLocked(ctx, command); e != nil {
			return nil, e
		}
	}
	if exists {
		return nil, nil
	}
	reports, e := c.readRuntimeReports(commands)
	if e != nil {
		return nil, e
	}
	if report, ok := reports[command.OperationID]; ok {
		if _, e = c.flushRuntimeReport(ctx, report, command); e != nil {
			return nil, e
		}
	}
	actual, e := c.runtimeLookup(ctx, c.cfg.HelperSocket, command.OperationID)
	if e != nil {
		// INS-40: a helper 409 with a typed VMM exit class is reported once
		// to the CP as evidence (lifecycleMu is held); the error stands.
		c.reportVMMExit(ctx, command, e)
		if helperOwnershipUncertain(e) {
			return nil, &runtimeLookupRefusal{err: e}
		}
		return nil, e
	}
	if actual == nil {
		return nil, nil
	}
	return actual, c.reportRuntime(ctx, *actual, command)
}

// A running-machine delete is a stop transaction followed by a deletion
// transaction. The root deletion receipt is never requested before the exact
// required stop has a durable control-plane completion acknowledgement.
func (c *Client) reconcileDesiredDeletion(ctx context.Context, command machines.Command, desired machines.DesiredState) error {
	c.lifecycleMu.Lock()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		c.lifecycleMu.Unlock()
		return e
	}
	persisted, exists := commands[command.OperationID]
	if receipt, received := receipts[command.OperationID]; c.lock == nil || !exists || !received || persisted.SHA256() != command.SHA256() || !validCommandReceipt(receipt, command) {
		c.lifecycleMu.Unlock()
		return errors.New("durably received deletion assignment required")
	}
	deletions, e := c.readDeletions(commands)
	if e != nil {
		c.lifecycleMu.Unlock()
		return e
	}
	if previous, exists := deletions[command.OperationID]; exists {
		if previous.DeleteOperationID != desired.DeleteOperationID {
			c.lifecycleMu.Unlock()
			return errors.New("desired deletion operation changed")
		}
		c.lifecycleMu.Unlock()
		_, e = c.DeleteRuntime(ctx, command.OperationID)
		return e
	}
	if desired.StopOperationID != "" {
		if !qualificationHex32.MatchString(desired.StopOperationID) || c.runtimeAuthorizedStop == nil {
			c.lifecycleMu.Unlock()
			return errors.New("required deletion stop unavailable")
		}
		_, e = c.stopRuntimeLockedFor(ctx, command, desired.StopOperationID)
		if e != nil {
			c.lifecycleMu.Unlock()
			return e
		}
	}
	c.lifecycleMu.Unlock()
	_, e = c.DeleteRuntime(ctx, command.OperationID)
	return e
}
