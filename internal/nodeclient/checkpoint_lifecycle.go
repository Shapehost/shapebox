package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// incorporateCheckpointResume makes an independently completed resume visible to
// ordinary observation/stop reconciliation. Its historical result is NOT fresh
// liveness: only subsequent helper inspection may produce a runtime observation.
// The CP acknowledgement already exists from dedicated resume authorization;
// this path neither requests nor exercises generic launch authority.
func (c *Client) incorporateCheckpointResume(ctx context.Context, command machines.Command, result hostruntime.ResumeResult) error {
	if command.CheckpointResume == nil || !result.ValidFor(*command.CheckpointResume) {
		return errors.New("invalid checkpoint lifecycle result")
	}
	return c.prepareCheckpointResume(ctx, command)
}

// prepareCheckpointResume reserves the bounded lifecycle inbox BEFORE privileged
// resume. The dedicated authorization has already recorded the CP receipt. This
// is assignment bookkeeping only and never publishes running evidence.
func (c *Client) prepareCheckpointResume(ctx context.Context, command machines.Command) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.lock == nil || (command.Version != 5 && command.Version != 6 && command.Version != 7) || !command.Valid() || command.NodeID != c.nodeID() {
		return errors.New("invalid checkpoint lifecycle reservation")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	commands, receipts, err := c.readCommandInbox(dir)
	if err != nil {
		return err
	}
	if old, ok := commands[command.OperationID]; ok {
		if old.SHA256() != command.SHA256() {
			return errors.New("checkpoint assignment changed")
		}
	} else if len(commands) >= 1024 {
		return errors.New("command inbox retention required")
	}
	if receipt, ok := receipts[command.OperationID]; ok {
		if !validCommandReceipt(receipt, command) {
			return errors.New("checkpoint receipt changed")
		}
		return nil
	}
	raw, err := canonicalCommand(command)
	if err != nil {
		return err
	}
	// Written by descriptor beneath the pinned state directory (SEC-90).
	inbox, err := c.ensureCommandJournal("command-inbox")
	if err != nil {
		return err
	}
	defer inbox.Close()
	if err = writeImmutableAt(inbox, command.OperationID+".command.json", raw); err != nil {
		return err
	}
	var receipt machines.CommandReceipt
	if err = c.post(ctx, "/v1/nodes/commands/ack", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &receipt, true); err != nil {
		return err
	}
	if !validCommandReceipt(receipt, command) {
		return errors.New("invalid checkpoint assignment acknowledgement")
	}
	receipt.ReceivedAt = receipt.ReceivedAt.UTC()
	raw, err = json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeImmutableAt(inbox, command.OperationID+".receipt.json", raw)
}
