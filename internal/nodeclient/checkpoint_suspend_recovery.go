package nodeclient

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// SuspendRecoveryObserver asks the helper for one read-only observation of
// a suspend that failed after its durable intent (CKP-105 follow-up, slice S2
// of docs/design/checkpoint-post-pause-recovery.md).
type SuspendRecoveryObserver func(context.Context, string, hostruntime.SuspendRecoveryProbe, executiongrant.Grant) (hostruntime.SuspendRecoveryObservation, error)

// SetSuspendRecoveryObserver installs the helper probe. With it, and a
// helper socket, the heartbeat advertises machines.SuspendRecoveryCapability
// and a retained suspend whose failure the CP recorded is probed.
func (c *Client) SetSuspendRecoveryObserver(observer SuspendRecoveryObserver) {
	c.setLifecycleHook(func() { c.suspendRecoveryObserver = observer })
}

// suspendRecoveryProbeSpacing bounds how often this agent asks the CP for a
// probe of one suspend. The CP decides whether one is due; this only keeps
// the two-second checkpoint loop from asking every pass.
const suspendRecoveryProbeSpacing = 30 * time.Second

type suspendRecoveryProbeRequest struct {
	Probe hostruntime.SuspendRecoveryProbe `json:"probe"`
	Grant executiongrant.Grant             `json:"grant"`
}

// probeSuspendRecovery is the read-only S2 step of a retained suspend whose
// typed failure the CP recorded: request a probe, ask the helper, and post
// the observation. Every outcome is logged and none fails the delivery: the
// probe changes nothing on the host, and the CP alone moves the checkpoint.
// The caller holds checkpointMu.
func (c *Client) probeSuspendRecovery(ctx context.Context, s checkpointState) error {
	if s.Phase != "suspend" || s.Suspend == nil {
		return nil
	}
	c.mu.Lock()
	observer, socket := c.suspendRecoveryObserver, c.cfg.HelperSocket
	c.mu.Unlock()
	if observer == nil || socket == "" {
		return nil
	}
	now := time.Now()
	if last, ok := c.suspendRecoveryProbedAt[s.SHA256]; ok && now.Sub(last) < suspendRecoveryProbeSpacing && !now.Before(last) {
		return nil
	}
	if c.suspendRecoveryProbedAt == nil {
		c.suspendRecoveryProbedAt = map[string]time.Time{}
	}
	if len(c.suspendRecoveryProbedAt) >= suspendFailureRecordLimit {
		c.suspendRecoveryProbedAt = map[string]time.Time{}
	}
	c.suspendRecoveryProbedAt[s.SHA256] = now
	outcome := func(v string, attrs ...any) {
		slog.Info("checkpoint_suspend_recovery_probe", append([]any{"checkpoint_id", s.CheckpointID, "operation_id", s.Suspend.Source.SuspendOperationID, "outcome", v}, attrs...)...)
	}
	call, cancel := context.WithTimeout(ctx, hostruntime.SuspendRecoveryProbeWindow)
	defer cancel()
	var request suspendRecoveryProbeRequest
	if e := c.post(call, "/v1/nodes/checkpoints/suspend-recovery-probe", map[string]string{"checkpoint_id": s.CheckpointID, "command_sha256": s.SHA256}, &request, true); e != nil {
		var refused *RequestError
		switch {
		case errors.As(e, &refused) && (refused.Status == 404 || refused.Status == 403):
			// A control plane without the route (REV_S3/S4).
			outcome("unsupported", "status", refused.Status)
		case errors.As(e, &refused) && refused.Status == 409:
			// Not due, not eligible, or already held.
			outcome("not_due")
		default:
			outcome("cp_unavailable")
		}
		return nil
	}
	q, g := request.Probe, request.Grant.Payload
	src := s.Suspend.Source
	at := time.Now().UTC()
	if !q.ValidAt(at) || q.Suspend.CheckpointID != s.CheckpointID || !sameCheckpointJSON(q.Suspend, *s.Suspend) || g.Scope != executiongrant.CheckpointSuspendRecoveryProbeScope || g.CommandSHA256 != q.SHA256() || g.NodeID != src.NodeID || g.NodeGenerationSHA256 != src.NodeGenerationSHA256 || g.OperationID != src.SuspendOperationID || !at.Before(g.ExpiresAt) || g.ExpiresAt.After(q.ExpiresAt) {
		outcome("binding_mismatch")
		return nil
	}
	observation, e := observer(call, socket, q, request.Grant)
	if e != nil {
		outcome("helper_unavailable")
		return nil
	}
	if !observation.ValidFor(q) {
		outcome("invalid_observation")
		return nil
	}
	var response struct {
		Observation hostruntime.SuspendRecoveryObservation `json:"observation"`
		Replay      bool                                   `json:"replay"`
	}
	if e = c.post(call, "/v1/nodes/checkpoints/suspend-recovery-observed", observation, &response, true); e != nil {
		outcome("observation_refused", "class", string(observation.Class))
		return nil
	}
	if !reflect.DeepEqual(response.Observation, observation) && !sameCheckpointJSON(response.Observation, observation) {
		outcome("acknowledgment_mismatch", "class", string(observation.Class))
		return nil
	}
	outcome("observed", "class", string(observation.Class), "residue", len(observation.Residue), "held", !hostruntime.SuspendResidueAbortable(observation.Class))
	return nil
}

// suspendRecoveryAdvertised reports whether the heartbeat advertises the S2
// capability: the probe is installed and the helper socket configured. The
// caller holds mu.
func (c *Client) suspendRecoveryAdvertised() bool {
	return c.suspendRecoveryObserver != nil && c.cfg.HelperSocket != ""
}
