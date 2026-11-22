package hostruntime

import (
	"context"
	"errors"
)

// ErrRuntimeSuspended means a runtime lookup found no live runtime because the
// operation exited into the workspace's current suspended checkpoint. It is a
// settled state, not uncertain ownership. Callers that do not handle it
// explicitly see an error and so still refuse to act, as they did before.
var ErrRuntimeSuspended = errors.New("runtime suspended in checkpoint")

// SuspendedRuntime is the read-only lookup answer for a suspended operation.
type SuspendedRuntime struct {
	Version            int    `json:"version"`
	Scope              string `json:"scope"`
	OperationID        string `json:"operation_id"`
	CommandSHA256      string `json:"command_sha256"`
	SuspendOperationID string `json:"suspend_operation_id"`
	CheckpointID       string `json:"checkpoint_id"`
}

func (s SuspendedRuntime) Valid() bool {
	return s.Version == 1 && s.Scope == "persistent_runtime_suspended" && operationPattern.MatchString(s.OperationID) && digestPattern.MatchString(s.CommandSHA256) && operationPattern.MatchString(s.SuspendOperationID) && s.SuspendOperationID != s.OperationID && s.CheckpointID != ""
}

// SuspendedRuntimeError carries a SuspendedRuntime through lookup APIs that
// return (status, error). It matches ErrRuntimeSuspended with errors.Is.
type SuspendedRuntimeError struct {
	Runtime SuspendedRuntime
}

func (e *SuspendedRuntimeError) Error() string   { return ErrRuntimeSuspended.Error() }
func (e *SuspendedRuntimeError) Is(t error) bool { return t == ErrRuntimeSuspended }

// LookupSuspended answers whether id is the source of the workspace's current
// suspended checkpoint. It applies the same rule that opens a manager over a
// suspended checkpoint (checkpointOpenLocked): a settled successor projection,
// no active work, exactly one unclaimed suspended capture, and no stop record
// for id. Anything else stays ErrRecoveryRequired. It reads only.
func (m *PersistentManager) LookupSuspended(ctx context.Context, id string) (SuspendedRuntime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z SuspendedRuntime
	if !operationPattern.MatchString(id) {
		return z, ErrInvalid
	}
	if m.session != nil {
		return z, ErrRecoveryRequired
	}
	g, e := readCheckpointSuccessorProjection(ctx, m.p)
	if e != nil {
		return z, e
	}
	return suspendedRuntimeFor(g, id)
}

func suspendedRuntimeFor(g checkpointProjection, id string) (SuspendedRuntime, error) {
	var z SuspendedRuntime
	if !g.present || g.active {
		return z, ErrRecoveryRequired
	}
	if _, ok := g.stopped[id]; ok {
		return z, ErrRecoveryRequired
	}
	if _, ok := g.stops[id]; ok {
		return z, ErrRecoveryRequired
	}
	latest, e := currentSuspendedCapture(g)
	if e != nil {
		return z, e
	}
	if latest == nil || latest.Command.Source.StartOperationID != id {
		return z, ErrRecoveryRequired
	}
	s := SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: id, CommandSHA256: latest.Command.Source.StartCommandSHA256, SuspendOperationID: latest.Command.Source.SuspendOperationID, CheckpointID: latest.Command.CheckpointID}
	if !s.Valid() {
		return z, ErrRecoveryRequired
	}
	return s, nil
}

// LookupSuspended routes to the owning manager, like Inspect.
func (f *PersistentFleet) LookupSuspended(ctx context.Context, id string) (SuspendedRuntime, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, v, e := f.lookup(id)
	if e != nil {
		return SuspendedRuntime{}, e
	}
	if f.checkpointActivities[v.Owner] != nil {
		return SuspendedRuntime{}, ErrBusy
	}
	return m.LookupSuspended(ctx, id)
}
