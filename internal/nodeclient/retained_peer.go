package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"path/filepath"
)

type RetainedStoppedLookup func(context.Context, string, machines.Command) (*hostruntime.PersistentStatus, error)

func (c *Client) retainedPeerCommand(operation, hash string) (machines.Command, error) {
	var zero machines.Command
	if c.lock == nil || c.cfg.HelperSocket == "" || !qualificationHex32.MatchString(operation) || !qualificationHex64.MatchString(hash) {
		return zero, errors.New("exact retained assignment required")
	}
	commands, receipts, err := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if err != nil {
		return zero, err
	}
	q, ok := commands[operation]
	r, received := receipts[operation]
	if !ok || !received || !validCommandReceipt(r, q) || q.SHA256() != hash || q.NodeID != c.nodeID() {
		return zero, errors.New("retained assignment binding differs")
	}
	return q, nil
}

// ReconcileRetainedStop reports an existing genuine terminal status. The supplied
// stop ID must already have been admitted by the CP. This never asks the helper
// to stop, recover ownership, enroll, qualify or run ordinary reconciliation.
func (c *Client) ReconcileRetainedStop(ctx context.Context, operation, hash, stopID string, lookup RetainedStoppedLookup) (machines.StopCompletion, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	var zero machines.StopCompletion
	if !qualificationHex32.MatchString(stopID) || lookup == nil {
		return zero, errors.New("selected admitted stop and retained lookup required")
	}
	q, err := c.retainedPeerCommand(operation, hash)
	if err != nil {
		return zero, err
	}
	s, exists, err := c.readStop(q)
	if err != nil {
		return zero, err
	}
	if exists && s.StopOperationID != stopID {
		return zero, errors.New("different retained stop intent")
	}
	if exists && s.Completion != nil {
		return *s.Completion, nil
	}
	if !exists || s.Status == nil {
		var desired machines.DesiredState
		if err = c.post(ctx, "/v1/nodes/commands/desired", map[string]string{"operation_id": operation, "command_sha256": hash}, &desired, true); err != nil {
			return zero, err
		}
		if desired.OperationID != operation || desired.CommandSHA256 != hash || desired.MachineID != q.MachineID || desired.AssignmentID != q.AssignmentID || desired.NodeID != q.NodeID || desired.StopOperationID != stopID || (desired.DesiredState != "stopped" && desired.DesiredState != "deleted") {
			return zero, errors.New("stop admission differs")
		}
		status, err := lookup(ctx, c.cfg.HelperSocket, q)
		if err != nil {
			return zero, err
		}
		if status == nil || !status.ValidObservation() || status.State != "stopped" || status.OperationID != operation || status.CommandSHA256 != hash || (status.Shutdown != nil && status.Shutdown.StopOperationID != stopID) {
			return zero, errors.New("normal stopped proof unavailable")
		}
		s = stopState{Version: 1, OperationID: operation, CommandSHA256: hash, StopOperationID: stopID, Status: status}
		if err = c.saveStop(s); err != nil {
			return zero, err
		}
	}
	// Existing exact report/stop outboxes implement receipt-before-ack and replay.
	if _, err = c.stopRuntimeLockedFor(ctx, q, stopID); err != nil {
		return zero, err
	}
	s, _, err = c.readStop(q)
	if err != nil || s.Completion == nil {
		return zero, errors.New("stop completion missing")
	}
	return *s.Completion, nil
}
func (c *Client) DeliverRetainedDeletion(ctx context.Context, operation, hash, deleteID string) (machines.DeletionCompletion, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	var zero machines.DeletionCompletion
	if !qualificationHex32.MatchString(deleteID) {
		return zero, errors.New("exact deletion ID required")
	}
	q, err := c.retainedPeerCommand(operation, hash)
	if err != nil {
		return zero, err
	}
	commands, _, err := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if err != nil {
		return zero, err
	}
	records, err := c.readDeletions(commands)
	if err != nil {
		return zero, err
	}
	s, exists := records[operation]
	if exists && s.DeleteOperationID != deleteID {
		return zero, errors.New("different retained deletion intent")
	}
	if !exists {
		if len(records) >= 1024 {
			return zero, errors.New("deletion retention required")
		}
		a, err := c.deleteAuthorization(ctx, q)
		if err != nil {
			return zero, err
		}
		if a.DeleteOperationID != deleteID {
			return zero, errors.New("deletion admission differs")
		}
		s = deletionState{Version: 1, OperationID: operation, CommandSHA256: hash, DeleteOperationID: deleteID}
		if err = c.saveDeletion(s); err != nil {
			return zero, err
		}
	}
	s, err = c.flushDeletion(ctx, s, q)
	if err != nil {
		return zero, err
	}
	return *s.Completion, nil
}
