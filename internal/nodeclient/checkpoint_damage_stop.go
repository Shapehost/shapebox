package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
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
		return errDamageStopPending
	}
	if s.Completion != nil {
		return nil
	}
	// Either network call can outlive the local proof. Recheck the
	// canonical record before requesting compute release and again
	// before replacing the proof with the completion receipt.
	proof, err := json.Marshal(s)
	if err != nil {
		return err
	}
	confirm := func() error {
		current, present, err := c.readDamageStop(r, stop)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(current)
		if !present || err != nil || !bytes.Equal(raw, proof) {
			return errors.New("changed recovery stop proof")
		}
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
	if err = confirm(); err != nil {
		return err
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
	if err = confirm(); err != nil {
		return err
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
		err = c.reconcileDamageStopLocked(attempt, records[id], nil)
		cancel()
		if errors.Is(err, errDamageStopPending) {
			c.queueDamageStopLocked(damageStopHint{id, records[id].SHA256()})
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// The helper must independently verify the signed grant against live
// trust and match the original managed child before committing a stop.
type damageStopHelper func(context.Context, string, hostruntime.CheckpointDamageRecoveryResult, executiongrant.Grant, string) (hostruntime.PersistentStatus, error)

var errDamageStopPending = errors.New("missing recovery stop proof")

// Hints are volatile. The next lifecycle pass can rebuild them from
// fresh desired state. Keep one slot per owner and bound stale entries.
type damageStopHint struct{ operation, startup string }

func (c *Client) queueDamageStopLocked(h damageStopHint) {
	for _, q := range c.damageStopQueue {
		if q.operation == h.operation {
			return
		}
	}
	if len(c.damageStopQueue) < 1024 {
		c.damageStopQueue = append(c.damageStopQueue, h)
	}
}

// A full shutdown has a separate budget from the short replay sweep.
// Pop before attempting so a failing owner cannot block later entries.
func (c *Client) dispatchDamageStop(ctx context.Context) error {
	if !c.lifecycleMu.TryLock() {
		return nil
	}
	defer c.lifecycleMu.Unlock()
	if err := ctx.Err(); err != nil || len(c.damageStopQueue) == 0 {
		return err
	}
	h := c.damageStopQueue[0]
	c.damageStopQueue = c.damageStopQueue[1:]
	helper := c.runtimeDamageStop
	if helper == nil || c.cfg.HelperSocket == "" || !qualificationHex32.MatchString(h.operation) {
		return errors.New("invalid recovery stop configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 140*time.Second)
	defer cancel()
	records, err := c.readDamageStartupsLocked()
	if err != nil {
		return err
	}
	r, ok := records[h.operation]
	if !ok || h.startup != r.SHA256() {
		return errors.New("changed accepted recovery")
	}
	return c.reconcileDamageStopLocked(ctx, r, helper)
}

// RunDamageRecoveryWorker never treats a hint as authority. Recheck the
// local startup, desired assignment and signed grant on every attempt.
func (c *Client) RunDamageRecoveryWorker(ctx context.Context, onError func()) {
	var nextStartup time.Time
	for ctx.Err() == nil {
		if err := c.dispatchDamageStop(ctx); err != nil && ctx.Err() == nil && onError != nil {
			onError()
		}
		if ctx.Err() == nil && !time.Now().Before(nextStartup) {
			if err := c.recoverDamageStartup(ctx); err != nil && ctx.Err() == nil && onError != nil {
				onError()
			}
			if err := c.retryDamageStartup(ctx); err != nil && ctx.Err() == nil && onError != nil {
				onError()
			}
			nextStartup = time.Now().Add(30 * time.Second)
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *Client) reconcileDamageStopLocked(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult, helper damageStopHelper) error {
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
	stop := d.StopOperationID
	if helper != nil {
		if err := c.prepareDamageStopLocked(ctx, r, stop, helper); err != nil {
			return err
		}
	}
	return c.flushDamageStopLocked(ctx, r, stop)
}

// Persist intent before the first helper call and proof before reporting.
// An interrupted intent requires a fresh grant and the same stop identity.
func (c *Client) prepareDamageStopLocked(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult, stop string, helper damageStopHelper) error {
	saved, exists, err := c.readDamageStop(r, stop)
	if err != nil {
		return err
	}
	if exists && saved.Status != nil {
		return nil
	}
	v := r.Status
	intent := stopState{Version: 2, RecoveryResultSHA256: r.SHA256(), OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, StopOperationID: stop}
	var auth machines.StopAuthorization
	if err = c.post(ctx, "/v1/nodes/commands/authorize-stop", map[string]string{"operation_id": v.OperationID, "command_sha256": v.CommandSHA256}, &auth, true); err != nil {
		return err
	}
	if !damageStopGrantBound(auth, r, stop, time.Now()) {
		return errors.New("invalid recovery stop authorization")
	}
	if !exists {
		if err = c.createDamageStopIntent(intent); err != nil {
			return err
		}
	}
	confirm := func() error {
		current, ok, e := c.readDamageStop(r, stop)
		if e != nil {
			return e
		}
		if !ok || current != intent {
			return errors.New("changed recovery stop intent")
		}
		return nil
	}
	if err = confirm(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(auth.Grant.Payload.ExpiresAt) {
		return executiongrant.ErrInvalid
	}
	status, err := helper(ctx, c.cfg.HelperSocket, r, auth.Grant, stop)
	if err != nil {
		return err
	}
	proof := intent
	proof.Status = &status
	if !validDamageStopState(proof, r, stop) {
		return errors.New("invalid recovered shutdown proof")
	}
	// Never replace a different or lost intent after a slow helper call.
	if err = confirm(); err != nil {
		return err
	}
	return c.saveStop(proof)
}

// Refuse to replace another writer's record if it appeared during authorization.
func (c *Client) createDamageStopIntent(intent stopState) error {
	dir, err := c.ensureCommandJournal("runtime-stops")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = boundedStopDirectoryAt(dir, intent.OperationID); err != nil {
		return err
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	return publishDamageRecordAt(dir, intent.OperationID+".json", raw)
}

// Check the complete envelope here. Only the helper has the trusted
// verification keys and can authorize action on the owned process.
func damageStopGrantBound(auth machines.StopAuthorization, r hostruntime.CheckpointDamageRecoveryResult, stop string, now time.Time) bool {
	p := auth.Grant.Payload
	expected := executiongrant.Payload{Version: 1, Scope: executiongrant.StopScope, KeyID: p.KeyID, CommandSHA256: r.Status.CommandSHA256, NodeID: r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID, NodeGenerationSHA256: r.Command.Candidate.Identity.NodeGenerationSHA256, OperationID: r.Status.OperationID, StopOperationID: stop, IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt}
	return auth.StopOperationID == stop && qualificationHex32.MatchString(stop) && stop != r.Status.OperationID && auth.Grant.Signature != "" &&
		p == expected && qualificationHex64.MatchString(p.KeyID) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) &&
		p.ExpiresAt.Sub(p.IssuedAt) <= executiongrant.MaxLifetime && now.Before(p.ExpiresAt)
}

// SetRuntimeDamageStop registers the dedicated transport without
// scheduling recovery work or enabling ordinary stop fallback.
func (c *Client) SetRuntimeDamageStop(helper damageStopHelper) {
	c.setLifecycleHook(func() { c.runtimeDamageStop = helper })
}
