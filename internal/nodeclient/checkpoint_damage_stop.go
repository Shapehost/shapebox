package nodeclient

import (
	"context"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// flushDamageStopLocked requires lifecycleMu and an accepted startup.
// The saved stop proof is the outbox. Both requests are deterministic
// across restart, even after the server drops a completed stop from its
// priority queue. Never obtain a new grant or call the helper here.
func (c *Client) flushDamageStopLocked(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult, stop string) error {
	if c.lock == nil {
		return errors.New("closed recovery stop client")
	}
	s, ok, err := c.readDamageStop(r, stop)
	if err != nil {
		return err
	}
	if !ok || s.Status == nil {
		return errors.New("missing recovery stop proof")
	}
	if s.Completion != nil {
		return nil
	}
	report := machines.RuntimeObservation{ReportKey: stop, OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, ObservedAt: *s.Status.StoppedAt, Status: *s.Status}
	var observed struct {
		Receipt machines.ObservationReceipt `json:"receipt"`
	}
	if err = c.post(ctx, "/v1/nodes/commands/observe", report, &observed, true); err != nil {
		return err
	}
	a := observed.Receipt
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	if a.ReportKey != stop || a.OperationID != s.OperationID || a.CommandSHA != s.CommandSHA256 ||
		a.MachineID != source.MachineID || a.NodeID != source.NodeID || a.ReportedState != "stopped" ||
		a.ObservedState != "stopped" || a.ReceivedAt.IsZero() || !a.Applied || !a.ReservationsHeld {
		return errors.New("invalid recovered stop observation receipt")
	}
	result := machines.StopResult{StopOperationID: stop, CommandSHA256: s.CommandSHA256, Status: *s.Status}
	var completed struct {
		Receipt machines.StopCompletion `json:"receipt"`
	}
	if err = c.post(ctx, "/v1/nodes/commands/stopped", result, &completed, true); err != nil {
		return err
	}
	s.Completion = &completed.Receipt
	if !validDamageStopState(s, r, stop) {
		return errors.New("invalid recovered stop completion")
	}
	return c.saveStop(s)
}
