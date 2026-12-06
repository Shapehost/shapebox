//go:build linux

package hostruntime

import (
	"context"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// suspendRecoveryInspectBound bounds the probe's one Firecracker Inspect. An
// unanswered Inspect is not a class (§3.1): the probe reports none.
const suspendRecoveryInspectBound = 2 * time.Second

// observeSuspendResidueOwner reports the live owner facts of a failed
// suspend (slice S2): whether the VMM's pidfd polled readable, whether the
// runtime identity still equals the launched record, and Firecracker's
// answered state. It sends only Inspect and changes nothing. The jail root
// it returns stays owned by the session.
func (s *persistentSession) observeSuspendResidueOwner(ctx context.Context) (suspendResidueOwner, *checkpoint.RuntimeIdentity, int) {
	var o suspendResidueOwner
	if s.stopped || s.pidfd < 0 {
		return o, nil, -1
	}
	o.Session = true
	exited := func() bool {
		n, e := unix.Poll([]unix.PollFd{{Fd: int32(s.pidfd), Events: unix.POLLIN}}, 0)
		return e != nil || n != 0
	}
	if exited() {
		o.PIDFDReadable = true
		return o, nil, s.jailfd
	}
	identity, e := s.CheckpointRuntimeIdentity(ctx)
	if e != nil {
		return o, nil, s.jailfd
	}
	o.IdentityEqual = true
	call, cancel := context.WithTimeout(ctx, suspendRecoveryInspectBound)
	v, e := s.client.Inspect(call)
	cancel()
	switch {
	case e != nil:
		// No answer: a snapshot create may still run.
	case v.VMMVersion != "1.16.0" || (v.State != "Running" && v.State != "Paused"):
		o.VMState = "unexpected"
	default:
		o.VMState = v.State
	}
	if exited() {
		o.PIDFDReadable, o.IdentityEqual, o.VMState = true, false, ""
		return o, nil, s.jailfd
	}
	return o, &identity, s.jailfd
}
