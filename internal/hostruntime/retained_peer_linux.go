//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// retainedPeer selects one original, unaliased owner without creating a manager,
// directory, qualification lane or background worker. The fleet lifecycle gate
// excludes competing work until the caller finishes its selected operation.
func (f *PersistentFleet) retainedPeer(ctx context.Context, id, hash string) (*PersistentManager, func(), context.Context, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(hash) {
		return nil, nil, nil, ErrInvalid
	}
	entries, err := f.entries()
	if err != nil {
		return nil, nil, nil, err
	}
	v, ok := entries[id]
	if !ok || v.Owner != id || v.CommandSHA256 != hash || v.RestoreManifestSHA256 != "" {
		return nil, nil, nil, ErrProfileConflict
	}
	for _, e := range entries {
		if e.Owner == id && e.OperationID != id {
			return nil, nil, nil, ErrRecoveryRequired
		}
	}
	if f.managers[id] != nil {
		return nil, nil, nil, ErrBusy
	}
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, id)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.PersistentNetworkMode = v.NetworkMode
	p.networkWorkspace = f.p.Workspace
	if profileHash(f.p) != v.ProfileSHA256 {
		return nil, nil, nil, ErrProfileConflict
	}
	if err = trusted(p.Workspace, true); err != nil {
		return nil, nil, nil, err
	}
	if graph, e := readCheckpointProjection(ctx, p); e != nil || graph.present {
		return nil, nil, nil, ErrRecoveryRequired
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, id)
	if err != nil {
		return nil, nil, nil, err
	}
	return &PersistentManager{ctx: f.ctx, p: p}, done, call, nil
}
func retainedPeerStopped(ctx context.Context, m *PersistentManager, id, hash string) (PersistentStatus, error) {
	var zero PersistentStatus
	// Owner-loss recovery is a distinct contract; never relabel its generated
	// terminal as an original normal stop. This selected owner has no aliases.
	if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent-recovery")); !os.IsNotExist(err) {
		return zero, ErrRecoveryRequired
	}
	history, err := m.history()
	if err != nil {
		return zero, err
	}
	status, ok := history[id]
	if !ok || !status.ValidObservation() || status.State != "stopped" || status.CommandSHA256 != hash || status.ProfileSHA256 != profileHash(m.p) || status.Evidence.RuntimeUID != m.p.UID {
		return zero, ErrRecoveryRequired
	}
	raw, err := readJournalMode(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json"), true)
	var p PersistentOwnership
	if err != nil || decode(raw, &p) != nil || p.Validate() != nil || p.OperationID != id || p.CommandSHA256 != hash || p.ProfileSHA256 != status.ProfileSHA256 || p.RuntimeUID != m.p.UID || p.RuntimeGID != m.p.GID || p.RuntimeProfileSHA256 != m.p.RuntimeShape().SHA256() || p.NetworkMode != persistentNetworkMode(m.p) {
		return zero, ErrRecoveryRequired
	}
	raw, err = readJournalMode(filepath.Join(m.p.Workspace, "persistent-ownership", id+".launched.json"), true)
	var launched LaunchedOwnership
	if err != nil || decode(raw, &launched) != nil || launched.Validate(p) != nil {
		return zero, ErrRecoveryRequired
	}
	for _, process := range []ProcessIdentity{p.Helper, launched.Process} {
		if _, err = ownershipProcess(process.PID); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != p.BootID {
		return zero, ErrRecoveryRequired
	}
	if _, err = transitionOwnedProcessesAbsent(ctx, "/proc", p.RuntimeUID); err != nil {
		return zero, err
	}
	if err = persistentDeleteResourcesAbsent(id); err != nil {
		return zero, err
	}
	return status, ctx.Err()
}

// LookupRetainedStopped returns the original receipt, including its original
// optional shutdown evidence. It never converts owner loss into a clean stop.
func (f *PersistentFleet) LookupRetainedStopped(ctx context.Context, id, hash string) (PersistentStatus, error) {
	m, done, call, err := f.retainedPeer(ctx, id, hash)
	if err != nil {
		return PersistentStatus{}, err
	}
	defer done()
	lock, err := persistentLock(m.p.Workspace)
	if err != nil {
		return PersistentStatus{}, err
	}
	defer lock.Close()
	return retainedPeerStopped(call, m, id, hash)
}
func (f *PersistentFleet) DeleteRetainedStopped(ctx context.Context, id, hash, deleteID string) (DeleteReceipt, error) {
	m, done, call, err := f.retainedPeer(ctx, id, hash)
	if err != nil {
		return DeleteReceipt{}, err
	}
	defer done()
	m.mu.Lock()
	defer m.mu.Unlock()
	lock, err := persistentLock(m.p.Workspace)
	if err != nil {
		return DeleteReceipt{}, err
	}
	defer lock.Close()
	if _, err = retainedPeerStopped(call, m, id, hash); err != nil {
		return DeleteReceipt{}, err
	}
	return m.deleteLocked(call, id, hash, deleteID, true)
}
