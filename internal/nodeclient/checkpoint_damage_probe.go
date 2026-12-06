package nodeclient

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// CheckpointDamageObserver asks the helper for one read-only damage
// diagnosis of a resume's checkpoint (CKP-10 slice S1,
// docs/design/checkpoint-damaged-recovery.md §2.1).
type CheckpointDamageObserver func(context.Context, string, hostruntime.CheckpointDamageProbe, executiongrant.Grant) (hostruntime.CheckpointDamageObservation, error)

// SetCheckpointDamageObserver installs the helper damage probe. Without it
// the node never asks for one.
func (c *Client) SetCheckpointDamageObserver(observer CheckpointDamageObserver) {
	c.setLifecycleHook(func() { c.checkpointDamageObserver = observer })
}

// checkpointDamageProbeSpacing bounds how often this agent asks the CP for a
// damage probe of one resume. The CP decides whether one is due (it records
// at most one diagnosis per checkpoint per D5 spacing); this only keeps a
// failing delivery loop from asking every pass.
const checkpointDamageProbeSpacing = 60 * time.Second

// checkpointDamageProbeLimit bounds the spacing map; it is reset when full.
const checkpointDamageProbeLimit = 256

type checkpointDamageProbeRequest struct {
	Probe hostruntime.CheckpointDamageProbe `json:"probe"`
	Grant executiongrant.Grant              `json:"grant"`
}

// probeCheckpointDamage is the read-only S1 step after a refusal probe the
// helper could not answer: request a damage probe, ask the helper, and post
// the diagnosis. Every outcome is logged with the class only and none fails
// the delivery: the diagnosis changes nothing on the host or in the CP's
// holds. The caller holds lifecycleMu.
func (c *Client) probeCheckpointDamage(ctx context.Context, command machines.Command) {
	observer, socket := c.checkpointDamageObserver, c.cfg.HelperSocket
	if observer == nil || socket == "" || command.Version != 5 || command.CheckpointResume == nil {
		return
	}
	now := time.Now()
	if last, ok := c.checkpointDamageProbedAt[command.OperationID]; ok && now.Sub(last) < checkpointDamageProbeSpacing && !now.Before(last) {
		return
	}
	if c.checkpointDamageProbedAt == nil || len(c.checkpointDamageProbedAt) >= checkpointDamageProbeLimit {
		c.checkpointDamageProbedAt = map[string]time.Time{}
	}
	c.checkpointDamageProbedAt[command.OperationID] = now
	resume := command.CheckpointResume
	outcome := func(v string, attrs ...any) {
		slog.Info("checkpoint_damage_probe", append([]any{"checkpoint_id", resume.Manifest.CheckpointID, "operation_id", command.OperationID, "outcome", v}, attrs...)...)
	}
	call, cancel := context.WithTimeout(ctx, hostruntime.CheckpointDamageProbeWindow)
	defer cancel()
	var request checkpointDamageProbeRequest
	if e := c.post(call, "/v1/nodes/checkpoints/damage-probe", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256()}, &request, true); e != nil {
		var refused *RequestError
		switch {
		case errors.As(e, &refused) && (refused.Status == 404 || refused.Status == 403):
			// A control plane without the route.
			outcome("unsupported", "status", refused.Status)
		case errors.As(e, &refused) && refused.Status == 409:
			// Not due, or no longer eligible.
			outcome("not_due")
		default:
			outcome("cp_unavailable")
		}
		return
	}
	q, g := request.Probe, request.Grant.Payload
	at := time.Now().UTC()
	if !q.ValidAt(at) || q.Resume.SHA256() != resume.SHA256() || q.Resume.Identity.OperationID != command.OperationID || g.Scope != executiongrant.CheckpointDamageProbeScope || g.CommandSHA256 != q.SHA256() || g.NodeID != q.Resume.Manifest.Source.NodeID || g.NodeGenerationSHA256 != q.Resume.Identity.NodeGenerationSHA256 || g.OperationID != command.OperationID || !at.Before(g.ExpiresAt) || g.ExpiresAt.After(q.ExpiresAt) {
		outcome("binding_mismatch")
		return
	}
	observation, e := observer(call, socket, q, request.Grant)
	if e != nil {
		outcome("helper_unavailable")
		return
	}
	if !observation.ValidFor(q) {
		outcome("invalid_observation")
		return
	}
	var reply struct {
		Observation hostruntime.CheckpointDamageObservation `json:"observation"`
		Replay      bool                                    `json:"replay"`
	}
	if e = c.post(call, "/v1/nodes/checkpoints/damage-observed", observation, &reply, true); e != nil {
		outcome("observation_refused", "class", observation.Diagnosis.Class)
		return
	}
	if !reflect.DeepEqual(reply.Observation, observation) && !sameCheckpointJSON(reply.Observation, observation) {
		outcome("acknowledgment_mismatch", "class", observation.Diagnosis.Class)
		return
	}
	outcome("observed", "class", observation.Diagnosis.Class, "replay", reply.Replay)
}
