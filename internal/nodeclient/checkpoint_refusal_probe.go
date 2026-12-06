package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"reflect"
	"time"
)

type CheckpointRefusalObserver func(context.Context, string, hostruntime.CheckpointResumeRefusalProbe, executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error)

func (c *Client) SetCheckpointRefusalObserver(observer CheckpointRefusalObserver) {
	c.setLifecycleHook(func() { c.checkpointRefusalObserver = observer })
}

// Caller holds lifecycleMu and has already observed an actual failed helper Inspect.
// A CP conflict for completed-resume recovery is not itself refusal evidence.
func (c *Client) observePrelaunchRefusal(ctx context.Context, command machines.Command) error {
	if c.checkpointRefusalObserver == nil {
		return errors.New("checkpoint refusal observer unavailable")
	}
	var request struct {
		Probe hostruntime.CheckpointResumeRefusalProbe `json:"probe"`
		Grant executiongrant.Grant                     `json:"grant"`
	}
	if err := c.post(ctx, "/v1/nodes/checkpoints/refusal-probe", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &request, true); err != nil {
		return err
	}
	q := request.Probe
	if !q.ValidAt(time.Now().UTC()) || q.Resume.SHA256() != command.CheckpointResume.SHA256() || q.Resume.Identity.OperationID != command.OperationID {
		return errors.New("checkpoint refusal probe binding mismatch")
	}
	result, err := c.checkpointRefusalObserver(ctx, c.cfg.HelperSocket, q, request.Grant)
	if err != nil {
		return fmt.Errorf("%w: %w", errCheckpointRefusalUnobserved, err)
	}
	if !result.ValidFor(q) {
		return errors.New("invalid checkpoint refusal observation")
	}
	var reply struct {
		Observation hostruntime.CheckpointResumeRefusalResult `json:"observation"`
		Replay      bool                                      `json:"replay"`
	}
	if err = c.post(ctx, "/v1/nodes/checkpoints/refusal-observed", result, &reply, true); err != nil {
		return err
	}
	if !reply.Observation.ValidFor(q) || !reflect.DeepEqual(reply.Observation, result) {
		return errors.New("checkpoint refusal acknowledgment mismatch")
	}
	return nil
}

// Checkpoint delivery can fail qualification before ordinary inbox admission.
// Diagnose only its exact authenticated command, without inventing an ACK.
func (c *Client) observeFailedCheckpointRefusal(ctx context.Context, command machines.Command) error {
	if command.Version != 5 || command.CheckpointResume == nil {
		return nil
	}
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.runtimeInspect == nil || c.cfg.HelperSocket == "" || c.checkpointRefusalObserver == nil {
		return errors.New("checkpoint refusal inspection unavailable")
	}
	if _, err := c.runtimeInspect(call, c.cfg.HelperSocket, command.OperationID); err == nil {
		return nil
	}
	if err := call.Err(); err != nil {
		return err
	}
	return c.observePrelaunchRefusalOrDamage(ctx, call, command)
}

// errCheckpointRefusalUnobserved marks a refusal probe the CP issued but the
// helper could not answer: the checkpoint itself may be damaged.
var errCheckpointRefusalUnobserved = errors.New("checkpoint refusal not observed")

// observePrelaunchRefusalOrDamage is observePrelaunchRefusal, followed by one
// read-only damage diagnosis (CKP-10 S1) when the helper answered the
// refusal probe with no observation (docs/design/checkpoint-damaged-recovery.md
// §4.1: refusal-probe failure, then damage-probe, then damage-observed). The
// diagnosis gets its own window from ctx; its outcome is logged and never
// changes the returned error. The caller holds lifecycleMu.
func (c *Client) observePrelaunchRefusalOrDamage(ctx, call context.Context, command machines.Command) error {
	err := c.observePrelaunchRefusal(call, command)
	if errors.Is(err, errCheckpointRefusalUnobserved) && ctx.Err() == nil {
		c.probeCheckpointDamage(ctx, command)
	}
	return err
}
