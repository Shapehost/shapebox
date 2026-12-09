package nodeclient

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type recoveryProbeBudgetKey struct{}
type recoveryProbeBudget struct {
	used   bool
	target string
	// superseded holds the assignments the CP answered superseded in this
	// pass (CKP-113). The CP grants no recovery probe for a non-current
	// operation, so the rotating probe skips them.
	superseded map[string]bool
}

// noteSuperseded records in this pass's budget that the CP answered id
// superseded. Outside a lifecycle pass it does nothing.
func noteSuperseded(ctx context.Context, id string) {
	if budget, ok := ctx.Value(recoveryProbeBudgetKey{}).(*recoveryProbeBudget); ok {
		if budget.superseded == nil {
			budget.superseded = map[string]bool{}
		}
		budget.superseded[id] = true
	}
}

type checkpointRecoveryRequest struct {
	Probe hostruntime.CheckpointRecoveryProbe `json:"probe"`
	Grant executiongrant.Grant                `json:"grant"`
}

type CheckpointRecoveryObserver func(context.Context, string, hostruntime.CheckpointRecoveryProbe, executiongrant.Grant) (hostruntime.CheckpointRecoveryProbeResult, error)

func (c *Client) SetCheckpointRecoveryObserver(observer CheckpointRecoveryObserver) {
	c.setLifecycleHook(func() { c.checkpointRecoveryObserver = observer })
}

// Called after ordinary reconciliation. An explicit helper Inspect
// must itself fail before requesting this separate, read-only CP authority.
// Neither an inspection error nor a heartbeat lapse is a death observation.
func (c *Client) observeFailedCheckpoint(ctx context.Context, command machines.Command) error {
	if command.Version != 5 || command.CheckpointResume == nil {
		return nil
	}
	if budget, ok := ctx.Value(recoveryProbeBudgetKey{}).(*recoveryProbeBudget); ok {
		if budget.used || (budget.target != "" && budget.target != command.OperationID) {
			return nil
		}
		budget.used = true
	}
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.runtimeInspect == nil || c.cfg.HelperSocket == "" {
		return errors.New("checkpoint recovery inspection unavailable")
	}
	if _, err := c.runtimeInspect(call, c.cfg.HelperSocket, command.OperationID); err == nil {
		return nil
	}
	if err := call.Err(); err != nil {
		return err
	}
	var request checkpointRecoveryRequest
	if err := c.post(call, "/v1/nodes/checkpoints/recovery-probe", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &request, true); err != nil {
		var rejected *RequestError
		if c.checkpointRefusalObserver != nil && errors.As(err, &rejected) && rejected.Status == http.StatusConflict {
			return c.observePrelaunchRefusalOrDamage(ctx, call, command)
		}
		return err
	}
	q := request.Probe
	if !q.ValidAt(time.Now().UTC()) || q.Resume.Command.SHA256() != command.CheckpointResume.SHA256() || q.Resume.Runtime.OperationID != command.OperationID || q.Resume.Runtime.CommandSHA256 != command.SHA256() {
		return errors.New("checkpoint recovery probe binding mismatch")
	}
	observer := c.checkpointRecoveryObserver
	if observer == nil {
		return errors.New("checkpoint recovery helper unavailable")
	}
	result, err := observer(call, c.cfg.HelperSocket, request.Probe, request.Grant)
	if err != nil {
		return err
	}
	if !result.ValidFor(q) {
		return errors.New("invalid checkpoint recovery observation")
	}
	var response struct {
		Observation hostruntime.CheckpointRecoveryProbeResult `json:"observation"`
		Replay      bool                                      `json:"replay"`
	}
	if err = c.post(call, "/v1/nodes/checkpoints/recovery-observed", result, &response, true); err != nil {
		return err
	}
	if !response.Observation.ValidFor(q) || !reflect.DeepEqual(response.Observation, result) {
		return errors.New("checkpoint recovery acknowledgment mismatch")
	}
	return nil
}

// Rotate independently of the lifecycle batch cursor: obsolete failed v5
// assignments must not monopolize the single expensive probe slot each tick.
// Assignments in skip (answered superseded this pass) are never selected.
func nextRecoveryProbe(ids []string, commands map[string]machines.Command, after string, skip map[string]bool) string {
	first := ""
	for _, id := range ids {
		c := commands[id]
		if c.Version != 5 || c.CheckpointResume == nil || skip[id] {
			continue
		}
		if first == "" {
			first = id
		}
		if id > after {
			return id
		}
	}
	return first
}
