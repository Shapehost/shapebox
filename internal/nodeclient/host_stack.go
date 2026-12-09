package nodeclient

import (
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
)

// CKP-22 host-stack guard, node side. The baseline is written only by the
// root sanction command (shapebox node host-stack-sanction) into this agent's
// state directory, owned by the agent account with mode 0400; the agent only
// reads it. The guard is armed only with
// automatic qualification, whose helper generation observation is the
// verified source of the current stack.

func (c *Client) hostStackBaselinePath() string {
	return filepath.Join(c.cfg.StateDirectory, hoststack.BaselineFileName)
}

// evaluateHostStack compares the stack in a validated generation observation
// (nil when the probe failed) with the baseline on disk, and records the
// result for the resume gate.
func (c *Client) evaluateHostStack(observed *hostruntime.GenerationObservation) hoststack.Status {
	var current *hoststack.Stack
	if observed != nil && observed.Valid() {
		if s, ok := hostruntime.HostStackOf(observed.Generation); ok {
			current = &s
		}
	}
	baseline, err := hoststack.ReadBaseline(c.hostStackBaselinePath(), os.Getuid())
	status := hoststack.Evaluate(baseline, err, current)
	c.hostStack.Store(&status)
	return status
}

// hostStackResumeGate refuses a new RAM-checkpoint resume while the host
// stack is not the sanctioned one. Before the first heartbeat has evaluated
// the stack, an existing (or unreadable) baseline refuses as unverified. The
// gate only declines to start: it writes nothing and alters no checkpoint,
// and its refusal is never turned into a prelaunch refusal observation
// (which would record the machine resume_refused).
func (c *Client) hostStackResumeGate() error {
	if !c.cfg.AutoQualification {
		return nil
	}
	if s := c.hostStack.Load(); s != nil {
		if reason := s.RefusalReason(); reason != "" {
			return &hoststack.Refusal{Reason: reason}
		}
		return nil
	}
	if b, err := hoststack.ReadBaseline(c.hostStackBaselinePath(), os.Getuid()); err != nil || b != nil {
		return &hoststack.Refusal{Reason: hoststack.ReasonUnverified}
	}
	return nil
}
