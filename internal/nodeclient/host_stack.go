package nodeclient

import (
	"errors"
	"os"
	"syscall"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
)

// CKP-22 host-stack guard, node side. The baseline is written only by the
// root sanction command (shapebox node host-stack-sanction) into this agent's
// state directory, owned by the agent account with mode 0400; the agent only
// reads it. The guard is armed only with
// automatic qualification, whose helper generation observation is the
// verified source of the current stack.

// readHostStackBaseline is hoststack.ReadBaseline for the baseline in the
// state directory, read below the state directory pinned once (SEC-90 slice
// 4): checked without following, opened once with openat2 below that
// descriptor, and refused unless the descriptor is the inode the check saw.
// The checks are ReadBaseline's: a regular file, closed to group and other,
// owned by owner. A missing state directory or baseline is no baseline.
func readHostStackBaseline(state string, owner int) (*hoststack.Baseline, error) {
	root, e := pinStateRoot(state)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return readHostStackBaselineAt(root, owner)
}

// readHostStackBaselineAt is readHostStackBaseline below the pinned state
// directory.
func readHostStackBaselineAt(root *os.File, owner int) (*hoststack.Baseline, error) {
	before, e := lstatJournalAt(root, hoststack.BaselineFileName)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	if before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&0o077 != 0 || int64(before.Uid) != int64(owner) {
		return nil, hoststack.ErrUnsafeBaseline
	}
	f, e := openJournalAt(root, hoststack.BaselineFileName, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	// The opened file must be the inspected one.
	if opened, e := journalStat(f); e != nil || opened.Dev != before.Dev || opened.Ino != before.Ino {
		return nil, hoststack.ErrUnsafeBaseline
	}
	return hoststack.DecodeBaseline(f)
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
	baseline, err := readHostStackBaseline(c.cfg.StateDirectory, os.Getuid())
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
	if b, err := readHostStackBaseline(c.cfg.StateDirectory, os.Getuid()); err != nil || b != nil {
		return &hoststack.Refusal{Reason: hoststack.ReasonUnverified}
	}
	return nil
}
