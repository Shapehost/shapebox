package hostruntime

import (
	"context"
	"os"
	"sort"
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
	return m.deleteLocked(ctx, originalID, commandHash, deleteID, nil)
}

// deleteLocked deletes below the workspace pinned from its owner lock: the
// manager's while it holds a session, held when the caller already locked
// the workspace (held), or one it takes here.
func (m *PersistentManager) deleteLocked(ctx context.Context, originalID, commandHash, deleteID string, held *os.File) (DeleteReceipt, error) {
	if err := checkpointRetirementFence(m.p.Workspace); err != nil {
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
	lock := m.lock
	if m.session == nil {
		lock = held
	}
	if lock == nil {
		taken, e := persistentProfileLock(m.p)
		if e != nil {
			return empty, e
		}
		defer taken.Close()
		lock = taken
	}
	// SEC-90 slice 5b: the history is read, and the deletion journal checked
	// and written, below the workspace the owner lock holds
	// (persistent_journal.go).
	root, e := pinPersistentWorkspace(lock, m.p.Workspace)
	if e != nil {
		return empty, e
	}
	defer root.Close()
	journal, e := openPersistentJournalIfExists(root, persistentJournalName)
	if e != nil {
		return empty, e
	}
	if journal != nil {
		defer journal.Close()
	}
	history, e := m.historyAt(journal, "")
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
	if e = mkdirJournalAt(root, persistentDeletionFamily); e == nil {
		if e = syncJournalDir(root); e != nil {
			return empty, e
		}
	} else if !os.IsExist(e) {
		return empty, e
	}
	dir, e := openPersistentJournal(root, persistentDeletionFamily)
	if e != nil {
		return empty, ErrRecoveryRequired
	}
	defer dir.Close()
	if e = syncJournalDir(root); e != nil {
		return empty, e
	}
	r := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: originalID, CommandSHA256: commandHash, DeleteOperationID: deleteID, ProfileSHA256: stopped.ProfileSHA256, DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}
	b, e := readJournalModeAt(dir, originalID+".intent.json", true)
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
		if _, e = lstatJournalAt(dir, originalID+".receipt.json"); !os.IsNotExist(e) {
			return empty, ErrRecoveryRequired
		}
		if e = persistentChainResourcesAbsent(members); e != nil {
			return empty, e
		}
		if e = writeExclusiveAt(dir, originalID+".intent.json", r); e != nil {
			return empty, e
		}
	} else {
		return empty, e
	}
	// A previous write may have persisted the file but failed its directory sync.
	// Make the exact intent durable before resuming any destructive step.
	if e = syncJournalDir(dir); e != nil {
		return empty, e
	}
	b, e = readJournalModeAt(dir, originalID+".receipt.json", true)
	if e == nil {
		var receipt DeleteReceipt
		if decode(b, &receipt) != nil || receipt != r {
			return empty, ErrRecoveryRequired
		}
		if e = persistentChainAbsent(m.p.Workspace, members); e != nil {
			return empty, e
		}
		if e = syncJournalDir(dir); e != nil {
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
	if e = writeExclusiveAt(dir, originalID+".receipt.json", r); e != nil {
		return empty, e
	}
	return r, nil
}

// retainedCount releases admission headroom only for durable, validated deletion
// receipts. An interrupted deletion must be explicitly resumed before new starts.
// The deletion journal is read below the workspace pinned by path (SEC-90
// slice 5b). The product callers read below a workspace they pinned
// themselves (retainedCountAt): Start and Restart from the owner lock they
// hold, fleetLegacyClear from the one its caller holds (or by path, once,
// in NewPersistentFleet).
func (m *PersistentManager) retainedCount(history map[string]PersistentStatus) (int, error) {
	root, e := pinPersistentWorkspace(nil, m.p.Workspace)
	if os.IsNotExist(e) {
		retired, e := retiredRestartCount(m.p.Workspace, history)
		return len(history) - retired, e
	}
	if e != nil {
		return 0, e
	}
	defer root.Close()
	return m.retainedCountAt(root, history)
}

// retainedCountAt is retainedCount below the pinned workspace.
func (m *PersistentManager) retainedCountAt(root *os.File, history map[string]PersistentStatus) (int, error) {
	dir, e := openPersistentJournalIfExists(root, persistentDeletionFamily)
	if e != nil {
		return 0, e
	}
	if dir == nil {
		retired, e := retiredRestartCount(m.p.Workspace, history)
		return len(history) - retired, e
	}
	defer dir.Close()
	names, e := listJournalAt(dir, persistentDeletionEntries+1)
	if e != nil {
		return 0, e
	}
	if len(names) > persistentDeletionEntries {
		return 0, ErrRecoveryRequired
	}
	sort.Strings(names)
	intents := map[string]DeleteReceipt{}
	receipts := map[string]DeleteReceipt{}
	for _, name := range names {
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
		b, e := readJournalModeAt(dir, name, false)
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
