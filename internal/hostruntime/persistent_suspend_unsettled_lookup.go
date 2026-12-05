package hostruntime

import (
	"context"
	"errors"
)

// ErrRuntimeSuspendUnsettled means a runtime lookup found the operation as the
// source of a suspend whose intent is retained without a receipt: the guest
// may be paused, still running, or gone, and only a later typed recovery
// (docs/design/checkpoint-post-pause-recovery.md S2–S5) may settle it. It is
// deliberately not ErrRecoveryRequired (no recovery path may key on it) and
// not ErrRuntimeSuspended (there is no suspended checkpoint). Callers that do
// not handle it explicitly see an error and still refuse to act.
var ErrRuntimeSuspendUnsettled = errors.New("runtime suspend unsettled")

type suspendFailureRecord struct {
	SuspendOperationID string
	Cause              FailureCause
}

// SuspendUnsettledRuntime is the read-only lookup answer for the source of an
// unsettled suspend (scope persistent_runtime_suspend_unsettled). Stage and
// Class are the typed cause of the suspend failure this helper process
// observed, or "unknown" when it observed none (for example after a helper
// restart). They are diagnostic only.
type SuspendUnsettledRuntime struct {
	Version            int    `json:"version"`
	Scope              string `json:"scope"`
	OperationID        string `json:"operation_id"`
	CommandSHA256      string `json:"command_sha256"`
	SuspendOperationID string `json:"suspend_operation_id"`
	CheckpointID       string `json:"checkpoint_id"`
	Stage              string `json:"stage"`
	Class              string `json:"class"`
}

// Valid checks the answer's shape and fixed enums.
func (s SuspendUnsettledRuntime) Valid() bool {
	if s.Version != 1 || s.Scope != "persistent_runtime_suspend_unsettled" || !operationPattern.MatchString(s.OperationID) || !digestPattern.MatchString(s.CommandSHA256) || !operationPattern.MatchString(s.SuspendOperationID) || s.SuspendOperationID == s.OperationID || !operationPattern.MatchString(s.CheckpointID) {
		return false
	}
	if s.Stage == "unknown" && s.Class == "unknown" {
		return true
	}
	return SuspendFailureCauseRetained(FailureCause{Version: FailureCauseVersion, Stage: s.Stage, Class: s.Class})
}

// SuspendUnsettledRuntimeError carries a SuspendUnsettledRuntime through lookup
// APIs that return (status, error). It matches ErrRuntimeSuspendUnsettled
// with errors.Is and nothing else. Error() names only opaque identifiers and
// fixed enums, so a log line that printed "helper probe rejected" before now
// names the typed state.
type SuspendUnsettledRuntimeError struct {
	Runtime SuspendUnsettledRuntime
}

func (e *SuspendUnsettledRuntimeError) Error() string {
	r := e.Runtime
	return ErrRuntimeSuspendUnsettled.Error() + ": checkpoint " + r.CheckpointID + " suspend operation " + r.SuspendOperationID + " stage " + r.Stage + " class " + r.Class
}
func (e *SuspendUnsettledRuntimeError) Is(t error) bool { return t == ErrRuntimeSuspendUnsettled }

// LookupSuspendUnsettled answers whether id is the source of exactly one
// suspend intent in this workspace that has no receipt. A retained session
// must be that source in state "suspending". It reads only: it changes no
// record, session or state, and it is never permission to act.
func (m *PersistentManager) LookupSuspendUnsettled(ctx context.Context, id string) (SuspendUnsettledRuntime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z SuspendUnsettledRuntime
	if !operationPattern.MatchString(id) {
		return z, ErrInvalid
	}
	if m.session != nil && (m.active.State != "suspending" || m.active.OperationID != id) {
		return z, ErrRecoveryRequired
	}
	g, e := readCheckpointAccountingProjection(ctx, m.p)
	if e != nil {
		return z, e
	}
	var found *SuspendCommand
	for sid, c := range g.suspends {
		if c.Source.StartOperationID != id {
			continue
		}
		if _, settled := g.suspended[sid]; settled {
			continue
		}
		if found != nil {
			return z, ErrRecoveryRequired
		}
		c := c
		found = &c
	}
	if found == nil {
		return z, ErrRecoveryRequired
	}
	if m.session != nil && m.active.CommandSHA256 != found.Source.StartCommandSHA256 {
		return z, ErrRecoveryRequired
	}
	out := SuspendUnsettledRuntime{Version: 1, Scope: "persistent_runtime_suspend_unsettled", OperationID: id, CommandSHA256: found.Source.StartCommandSHA256, SuspendOperationID: found.Source.SuspendOperationID, CheckpointID: found.CheckpointID, Stage: "unknown", Class: "unknown"}
	if r := m.suspendFailure; r != nil && r.SuspendOperationID == found.Source.SuspendOperationID && SuspendFailureCauseRetained(r.Cause) {
		out.Stage, out.Class = r.Cause.Stage, r.Cause.Class
	}
	if !out.Valid() {
		return z, ErrRecoveryRequired
	}
	return out, nil
}

// LookupSuspendUnsettled routes to the owning manager, like LookupSuspended.
func (f *PersistentFleet) LookupSuspendUnsettled(ctx context.Context, id string) (SuspendUnsettledRuntime, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, v, e := f.lookup(id)
	if e != nil {
		return SuspendUnsettledRuntime{}, e
	}
	if f.checkpointActivities[v.Owner] != nil {
		return SuspendUnsettledRuntime{}, ErrBusy
	}
	return m.LookupSuspendUnsettled(ctx, id)
}
