package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DeleteReceipt is a permanent tombstone. The original start journal remains intact.
type DeleteReceipt struct {
	Version             int       `json:"version"`
	Scope               string    `json:"scope"`
	OriginalOperationID string    `json:"original_operation_id"`
	CommandSHA256       string    `json:"command_sha256"`
	DeleteOperationID   string    `json:"delete_operation_id"`
	ProfileSHA256       string    `json:"profile_sha256"`
	DeletedAt           time.Time `json:"deleted_at"`
	RuntimeStopped      bool      `json:"runtime_stopped"`
	DisksRemoved        bool      `json:"disks_removed"`
}

func (r DeleteReceipt) Valid() bool {
	return r.Version == 1 && r.Scope == "persistent_linux_delete" && operationPattern.MatchString(r.OriginalOperationID) && operationPattern.MatchString(r.DeleteOperationID) && digestPattern.MatchString(r.CommandSHA256) && digestPattern.MatchString(r.ProfileSHA256) && !r.DeletedAt.IsZero() && r.RuntimeStopped && r.DisksRemoved
}

// Delete never adopts or terminates a process. Only a journaled clean stop may
// authorize removing the retained workspace belonging to that exact start.
func (m *PersistentManager) Delete(ctx context.Context, originalID, commandHash, deleteID string) (DeleteReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteLocked(ctx, originalID, commandHash, deleteID, false)
}
func (m *PersistentManager) deleteLocked(ctx context.Context, originalID, commandHash, deleteID string, workspaceLocked bool) (DeleteReceipt, error) {
	if err := checkpointLifecycleFence(m.p.Workspace); err != nil {
		return DeleteReceipt{}, err
	}
	if m.guestExecPending() {
		return DeleteReceipt{}, ErrBusy
	}
	var empty DeleteReceipt
	if !operationPattern.MatchString(originalID) || !operationPattern.MatchString(deleteID) || !digestPattern.MatchString(commandHash) {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if m.closed {
		return empty, ErrRecoveryRequired
	}
	if m.session != nil && m.active.OperationID == originalID {
		return empty, ErrBusy
	}
	if m.session != nil && m.lock == nil {
		return empty, ErrRecoveryRequired
	}
	if m.session == nil && !workspaceLocked {
		lock, e := persistentLock(m.p.Workspace)
		if e != nil {
			return empty, e
		}
		defer lock.Close()
	}
	history, e := m.history()
	if e != nil {
		return empty, e
	}
	stopped, ok := history[originalID]
	if !ok {
		return empty, ErrNotFound
	}
	if stopped.State != "stopped" || !stopped.ValidObservation() {
		return empty, ErrRecoveryRequired
	}
	if stopped.CommandSHA256 != commandHash || stopped.ProfileSHA256 != profileHash(m.p) {
		return empty, ErrProfileConflict
	}
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return empty, e
	}
	members, e := lineage.members(originalID)
	if e != nil {
		return empty, e
	}
	for _, id := range members {
		historical, ok := history[id]
		if !ok || historical.State != "stopped" || !historical.ValidObservation() || historical.ProfileSHA256 != profileHash(m.p) {
			return empty, ErrRecoveryRequired
		}
		if phase, linked := lineage.Records[id]; linked {
			spec := phase.Record.Spec
			parent, ok := history[spec.PreviousOperationID]
			if !phase.Launch || !phase.Retired || !ok || historical.CommandSHA256 != spec.CommandSHA256 || parent.CommandSHA256 != spec.PreviousCommandSHA256 || phase.Record.ProfileSHA256 != historical.ProfileSHA256 || parent.ProfileSHA256 != historical.ProfileSHA256 {
				return empty, ErrRecoveryRequired
			}
			if e = persistentDeletedAbsent(m.p.Workspace, spec.PreviousOperationID); e != nil {
				return empty, e
			}
		}
	}
	dir := filepath.Join(m.p.Workspace, "persistent-deletions")
	if e = os.Mkdir(dir, 0700); e == nil {
		if e = syncDir(m.p.Workspace); e != nil {
			return empty, e
		}
	} else if !os.IsExist(e) {
		return empty, e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return empty, ErrRecoveryRequired
	}
	if e = syncDir(m.p.Workspace); e != nil {
		return empty, e
	}
	r := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: originalID, CommandSHA256: commandHash, DeleteOperationID: deleteID, ProfileSHA256: stopped.ProfileSHA256, DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	intentPath := filepath.Join(dir, originalID+".intent.json")
	b, e := readJournalMode(intentPath, true)
	if e == nil {
		var saved DeleteReceipt
		if decode(b, &saved) != nil || !saved.Valid() || saved.OriginalOperationID != originalID {
			return empty, ErrRecoveryRequired
		}
		if saved.CommandSHA256 != commandHash || saved.DeleteOperationID != deleteID || saved.ProfileSHA256 != r.ProfileSHA256 {
			return empty, ErrProfileConflict
		}
		r = saved
	} else if os.IsNotExist(e) {
		if _, e = os.Lstat(filepath.Join(dir, originalID+".receipt.json")); !os.IsNotExist(e) {
			return empty, ErrRecoveryRequired
		}
		if e = persistentChainResourcesAbsent(members); e != nil {
			return empty, e
		}
		if e = writeExclusive(dir, originalID+".intent.json", r); e != nil {
			return empty, e
		}
	} else {
		return empty, e
	}
	// A previous write may have persisted the file but failed its directory sync.
	// Make the exact intent durable before resuming any destructive step.
	if e = syncDir(dir); e != nil {
		return empty, e
	}
	receiptPath := filepath.Join(dir, originalID+".receipt.json")
	b, e = readJournalMode(receiptPath, true)
	if e == nil {
		var receipt DeleteReceipt
		if decode(b, &receipt) != nil || receipt != r {
			return empty, ErrRecoveryRequired
		}
		if e = persistentChainAbsent(m.p.Workspace, members); e != nil {
			return empty, e
		}
		if e = syncDir(dir); e != nil {
			return empty, e
		}
		return receipt, nil
	}
	if !os.IsNotExist(e) {
		return empty, e
	}
	if e = persistentChainResourcesAbsent(members); e != nil {
		return empty, e
	}
	if e = removePersistentChain(m.p.Workspace, members); e != nil {
		return empty, e
	}
	if e = persistentChainAbsent(m.p.Workspace, members); e != nil {
		return empty, e
	}
	if e = writeExclusive(dir, originalID+".receipt.json", r); e != nil {
		return empty, e
	}
	return r, nil
}

// retainedCount releases admission headroom only for durable, validated deletion
// receipts. An interrupted deletion must be explicitly resumed before new starts.
func (m *PersistentManager) retainedCount(history map[string]PersistentStatus) (int, error) {
	dir := filepath.Join(m.p.Workspace, "persistent-deletions")
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		retired, e := retiredRestartCount(m.p.Workspace, history)
		return len(history) - retired, e
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return 0, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return 0, e
	}
	if len(entries) > 2048 {
		return 0, ErrRecoveryRequired
	}
	intents := map[string]DeleteReceipt{}
	receipts := map[string]DeleteReceipt{}
	for _, entry := range entries {
		name := entry.Name()
		suffix := ".intent.json"
		target := intents
		if strings.HasSuffix(name, ".receipt.json") {
			suffix = ".receipt.json"
			target = receipts
		} else if !strings.HasSuffix(name, suffix) {
			return 0, ErrRecoveryRequired
		}
		id := strings.TrimSuffix(name, suffix)
		if !operationPattern.MatchString(id) {
			return 0, ErrRecoveryRequired
		}
		b, e := readJournalMode(filepath.Join(dir, name), false)
		if e != nil {
			return 0, e
		}
		var r DeleteReceipt
		if decode(b, &r) != nil || !r.Valid() || r.OriginalOperationID != id {
			return 0, ErrRecoveryRequired
		}
		original, ok := history[id]
		if !ok || original.State != "stopped" || !original.ValidObservation() || original.ProfileSHA256 != r.ProfileSHA256 || original.CommandSHA256 != r.CommandSHA256 {
			return 0, ErrRecoveryRequired
		}
		target[id] = r
	}
	if len(intents) != len(receipts) {
		return 0, ErrRecoveryRequired
	}
	for id, r := range receipts {
		if intents[id] != r {
			return 0, ErrRecoveryRequired
		}
		if e = persistentDeletedAbsent(m.p.Workspace, id); e != nil {
			return 0, e
		}
	}
	retired, e := retiredRestartCount(m.p.Workspace, history)
	if e != nil {
		return 0, e
	}
	retained := len(history) - len(receipts) - retired
	if retained < 0 {
		return 0, ErrRecoveryRequired
	}
	return retained, nil
}

func persistentChainResourcesAbsent(ids []string) error {
	for _, id := range ids {
		if e := persistentDeleteResourcesAbsent(id); e != nil {
			return e
		}
	}
	return nil
}
func persistentChainAbsent(workspace string, ids []string) error {
	for _, id := range ids {
		if e := persistentDeletedAbsent(workspace, id); e != nil {
			return e
		}
	}
	return nil
}
func removePersistentChain(workspace string, ids []string) error {
	if e := persistentChainResourcesAbsent(ids); e != nil {
		return e
	}
	for _, id := range ids {
		if e := removePersistentOwned(workspace, id); e != nil {
			return e
		}
	}
	return nil
}
