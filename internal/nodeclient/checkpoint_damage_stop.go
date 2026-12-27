package nodeclient

import (
	"context"
	"errors"
	"sort"
	"time"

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

// retryDamageStopsLocked does not depend on lifecycle-priority or the
// ordinary inbox. The caller holds lifecycleMu and supplies a bounded
// context. Advance past failures so one owner cannot starve the rest.
func (c *Client) retryDamageStopsLocked(ctx context.Context) error {
	records, err := c.readDamageStartupsLocked()
	if err != nil || len(records) == 0 {
		return err
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	start := sort.Search(len(ids), func(i int) bool { return ids[i] > c.damageStopCursor })
	var failures []error
	for i := 0; i < min(len(ids), lifecycleBatchLimit); i++ {
		if ctx.Err() != nil {
			return errors.Join(append(failures, ctx.Err())...)
		}
		id := ids[(start+i)%len(ids)]
		c.damageStopCursor = id
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = c.retryDamageStopLocked(attempt, records[id])
		cancel()
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (c *Client) retryDamageStopLocked(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult) error {
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	status := r.Status
	var d machines.DesiredState
	if err := c.post(ctx, "/v1/nodes/commands/desired", map[string]string{"operation_id": status.OperationID, "command_sha256": status.CommandSHA256}, &d, true); err != nil {
		return err
	}
	if d.OperationID != status.OperationID || d.CommandSHA256 != status.CommandSHA256 || d.MachineID != source.MachineID || d.NodeID != source.NodeID || d.AssignmentID != r.Command.Candidate.Identity.AssignmentID || d.DesiredRevision < 1 {
		return errors.New("invalid recovery assignment")
	}
	if d.DesiredState == "superseded" && qualificationHex32.MatchString(d.CurrentOperationID) && d.CurrentOperationID != status.OperationID {
		return nil
	}
	if d.CurrentOperationID != status.OperationID || d.DeleteOperationID != "" {
		return errors.New("unexpected recovery owner")
	}
	if d.DesiredState == "running" && d.StopOperationID == "" {
		return nil
	}
	if d.DesiredState != "stopped" {
		return errors.New("unexpected recovery lifecycle state")
	}
	return c.flushDamageStopLocked(ctx, r, d.StopOperationID)
}
