//go:build linux

package hostruntime

// SEC-90 slice 5b: the base's path forms of the persistent lifecycle and
// deletion journals' operations (persistent.go, persistent_delete.go and
// persistent_restart.go before the slice), kept only to compare durable
// traces (TestSEC90Slice5bBarriersMatchPathForms) and as the mutation
// baseline. Only the names changed (methods became functions of the
// manager), and the calls between them name the path forms.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// sec90PathHistoricalLocked is historicalLocked with the path form's
// history.
func sec90PathHistoricalLocked(m *PersistentManager, id string) (PersistentStatus, error) {
	if m.lock == nil {
		return PersistentStatus{}, ErrRecoveryRequired
	}
	records, e := sec90PathHistoryForRecovery(m, "")
	if e != nil {
		return PersistentStatus{}, e
	}
	r, ok := records[id]
	if !ok {
		return r, ErrNotFound
	}
	return r, nil
}

// sec90PathReadDeletionReceipt is the fleet's replay of a deletion receipt
// (fleet.go resourceUsage before the slice).
func sec90PathReadDeletionReceipt(workspace, id string) ([]byte, error) {
	return readJournalMode(filepath.Join(workspace, "persistent-deletions", id+".receipt.json"), true)
}

func sec90PathStart(m *PersistentManager, ctx context.Context, id, commandSHA256 string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkpointLifecycleFence(m.p.Workspace); err != nil {
		return PersistentStatus{}, err
	}
	if m.session == nil && m.guestExecPending() {
		return PersistentStatus{}, ErrBusy
	}
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(commandSHA256) {
		return PersistentStatus{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return PersistentStatus{}, e
	}
	if m.closed || m.ctx.Err() != nil {
		return PersistentStatus{}, errors.New("runtime manager closed")
	}
	if m.session != nil {
		if m.active.OperationID != id {
			return PersistentStatus{}, ErrBusy
		}
		if m.active.CommandSHA256 != commandSHA256 {
			return PersistentStatus{}, ErrProfileConflict
		}
		return m.inspectLocked(ctx)
	}
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		return PersistentStatus{}, e
	}
	m.lock = lock
	keep := false
	defer func() {
		if !keep {
			m.releaseLock()
		}
	}()
	history, e := sec90PathHistoryForRecovery(m, "")
	if e != nil {
		return PersistentStatus{}, e
	}
	if old, ok := history[id]; ok {
		if old.ProfileSHA256 != profileHash(m.p) || old.CommandSHA256 != commandSHA256 {
			return PersistentStatus{}, ErrProfileConflict
		}
		return old, nil
	}
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return PersistentStatus{}, e
	}
	if _, claimed := lineage.Records[id]; claimed {
		return PersistentStatus{}, ErrProfileConflict
	}
	for operation, phase := range lineage.Records {
		if _, complete := history[operation]; !complete || !phase.Launch {
			return PersistentStatus{}, ErrRecoveryRequired
		}
	}
	if len(history) >= 1024 {
		return PersistentStatus{}, ErrRecoveryRequired
	}
	restored, e := restorePrepared(ctx, m.p, id, commandSHA256)
	if e != nil {
		return PersistentStatus{}, e
	}
	if !restored {
		if e = m.checkRetained(history); e != nil {
			return PersistentStatus{}, e
		}
	}
	deadline := time.Now().Add(90 * time.Second)
	if requestDeadline, ok := ctx.Deadline(); ok && requestDeadline.Before(deadline) {
		deadline = requestDeadline
	}
	startCtx, cancel := context.WithDeadline(m.ctx, deadline)
	defer cancel()
	if e = validateProfile(startCtx, m.p); e != nil {
		return PersistentStatus{}, e
	}
	retained, e := sec90PathRetainedCount(m, history)
	if e != nil {
		return PersistentStatus{}, e
	}
	if e = persistentAdmission(m.p, retained, persistentBootInodes(m.p, restored)); e != nil {
		return PersistentStatus{}, e
	}
	dir := filepath.Join(m.p.Workspace, "persistent")
	// LNX-01: a retry after an interrupted first start finds the directory
	// already created but possibly not durable in the workspace, so the
	// parent barrier runs on every start, not only after a fresh mkdir.
	if e = os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return PersistentStatus{}, e
	}
	if e = syncDir(m.p.Workspace); e != nil {
		return PersistentStatus{}, e
	}
	status := PersistentStatus{CommandSHA256: commandSHA256, NetworkMode: persistentNetworkMode(m.p), RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: id, ProfileSHA256: profileHash(m.p), State: "starting", StartedAt: time.Now().UTC()}
	if e = writeExclusive(dir, id+".intent.json", status); e != nil {
		return status, e
	}
	var session persistentBackend
	if restored {
		session, e = startPreparedPersistentSession(startCtx, m.p, id, commandSHA256)
	} else {
		// N3, LNX-18 (a): the window's children inherit the owner lock.
		session, e = startPersistentSession(withCreateWindowLock(startCtx, m.lock), m.p, id, commandSHA256)
	}
	if e != nil {
		if session != nil {
			m.session = session
			m.active = status
			keep = true
			return status, e
		}
		return sec90PathFailedCleanStart(m, status, e)
	}
	m.session = session
	m.active = status
	keep = true
	evidence, e := session.Inspect(startCtx)
	if e != nil {
		_ = sec90PathStopLocked(m)
		return m.active, e
	}
	m.active.State = "running"
	m.active.GuestBootID = evidence.GuestBootID
	m.active.Evidence = evidence
	if e = writeExclusive(dir, id+".started.json", m.active); e != nil {
		_ = sec90PathStopLocked(m)
		return m.active, e
	}
	return m.active, nil
}

func sec90PathInspect(m *PersistentManager, ctx context.Context, id string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !operationPattern.MatchString(id) {
		return PersistentStatus{}, ErrInvalid
	}
	if m.session != nil {
		if m.active.OperationID != id {
			return sec90PathHistoricalLocked(m, id)
		}
		return m.inspectLocked(ctx)
	}
	if graph, err := readCheckpointSuccessorProjection(ctx, m.p); err != nil {
		return PersistentStatus{}, err
	} else if graph.present {
		if stopped, ok := graph.stopped[id]; ok {
			return stopped, nil
		}
		return PersistentStatus{}, ErrRecoveryRequired
	}
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		return PersistentStatus{}, e
	}
	defer lock.Close()
	records, e := sec90PathHistoryForRecovery(m, "")
	if e != nil {
		return PersistentStatus{}, e
	}
	r, ok := records[id]
	if !ok {
		return r, ErrNotFound
	}
	return r, nil
}

func sec90PathStop(m *PersistentManager, ctx context.Context, id string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkpointLifecycleFence(m.p.Workspace); err != nil {
		return PersistentStatus{}, err
	}
	if e := ctx.Err(); e != nil {
		return PersistentStatus{}, e
	}
	if !operationPattern.MatchString(id) {
		return PersistentStatus{}, ErrInvalid
	}
	if m.session == nil {
		lock, e := persistentProfileLock(m.p)
		if e != nil {
			return PersistentStatus{}, e
		}
		defer lock.Close()
		records, e := sec90PathHistoryForRecovery(m, "")
		if e != nil {
			return PersistentStatus{}, e
		}
		r, ok := records[id]
		if !ok {
			return r, ErrNotFound
		}
		return r, nil
	}
	if id != m.active.OperationID {
		return sec90PathHistoricalLocked(m, id)
	}
	e := sec90PathStopLocked(m)
	return m.active, e
}

func sec90PathStopLocked(m *PersistentManager) error {
	if e := m.cancelGuestExec(); e != nil {
		return e
	}
	if handled, err := m.stopCheckpointLocked(); handled {
		return err
	}
	if m.session == nil {
		return nil
	}
	dir := filepath.Join(m.p.Workspace, "persistent")
	path := filepath.Join(dir, m.active.OperationID+".stop-intent.json")
	var journalErr error
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		intent := m.active
		intent.Shutdown = nil
		journalErr = writeExclusive(dir, filepath.Base(path), intent)
	} else if e != nil {
		journalErr = e
	}
	// Even a failed journal write must not abandon the child during shutdown.
	if e := m.session.Stop(); e != nil {
		return errors.Join(journalErr, e)
	}
	m.session = nil
	if journalErr != nil {
		return journalErr
	}
	now := time.Now().UTC()
	m.active.State = "stopped"
	m.active.StoppedAt = &now
	m.active.Evidence.CleanupVerified = true
	if e := writeExclusive(dir, m.active.OperationID+".stopped.json", m.active); e != nil {
		return e
	}
	m.releaseLock()
	return nil
}

func sec90PathHistoryForRecovery(m *PersistentManager, recoverID string) (map[string]PersistentStatus, error) {
	dir := filepath.Join(m.p.Workspace, "persistent")
	records := map[string]PersistentStatus{}
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		if m.session != nil {
			return nil, ErrRecoveryRequired
		}
		return records, nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return nil, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if len(entries) > 4096 {
		return nil, ErrRecoveryRequired
	}
	// LNX-01: Start creates this directory before its first intent, so a
	// crash between the two leaves it empty. Records are never removed: an
	// empty directory, like an absent one, holds no history.
	if len(entries) == 0 {
		if m.session != nil {
			return nil, ErrRecoveryRequired
		}
		return records, nil
	}
	intents := map[string]PersistentStatus{}
	all := map[string]PersistentStatus{}
	for _, entry := range entries {
		n := entry.Name()
		var id, suffix string
		for _, s := range []string{".intent.json", ".started.json", ".stop-intent.json", ".stopped.json"} {
			if len(n) > len(s) && n[len(n)-len(s):] == s {
				id = n[:len(n)-len(s)]
				suffix = s
				break
			}
		}
		if !operationPattern.MatchString(id) {
			return nil, ErrRecoveryRequired
		}
		raw, e := readJournalMode(filepath.Join(dir, n), false)
		var r PersistentStatus
		if e != nil || decode(raw, &r) != nil || !validRuntimeProfile(r.RuntimeProfile, r.RuntimeProfileSHA256) || !sameRuntimeProfile(r.RuntimeProfile, m.p.RuntimeProfile) || r.NetworkMode != persistentNetworkMode(m.p) || r.Version != 1 || r.Scope != "persistent_linux_runtime" || r.OperationID != id || !digestPattern.MatchString(r.ProfileSHA256) || !digestPattern.MatchString(r.CommandSHA256) || r.StartedAt.IsZero() {
			return nil, ErrRecoveryRequired
		}
		if suffix != ".stopped.json" && r.Shutdown != nil {
			return nil, ErrRecoveryRequired
		}
		if old, ok := all[id]; ok && (old.ProfileSHA256 != r.ProfileSHA256 || old.CommandSHA256 != r.CommandSHA256 || !old.StartedAt.Equal(r.StartedAt)) {
			return nil, ErrRecoveryRequired
		}
		all[id] = r
		if suffix == ".intent.json" {
			intents[id] = r
		}
		if suffix == ".stopped.json" {
			if r.State != "stopped" || r.StoppedAt == nil || !r.StoppedAt.After(r.StartedAt) || !r.Evidence.CleanupVerified || (r.Shutdown != nil && !r.Shutdown.validFor(r)) {
				return nil, ErrRecoveryRequired
			}
			records[id] = r
		}
	}
	ownedActive := ""
	if m.session != nil && m.lock != nil {
		i, ok := intents[m.active.OperationID]
		if !ok || i.ProfileSHA256 != m.active.ProfileSHA256 || i.CommandSHA256 != m.active.CommandSHA256 || !i.StartedAt.Equal(m.active.StartedAt) {
			return nil, ErrRecoveryRequired
		}
		if _, terminal := records[m.active.OperationID]; terminal {
			return nil, ErrRecoveryRequired
		}
		ownedActive = m.active.OperationID
	}
	for id, i := range intents {
		if id == ownedActive || id == recoverID {
			continue
		}
		r, ok := records[id]
		if !ok || r.ProfileSHA256 != i.ProfileSHA256 || !r.StartedAt.Equal(i.StartedAt) {
			return nil, ErrRecoveryRequired
		}
	}
	for id := range all {
		if _, ok := intents[id]; !ok {
			return nil, ErrRecoveryRequired
		}
		if _, ok := records[id]; !ok && id != ownedActive && id != recoverID {
			return nil, ErrRecoveryRequired
		}
	}
	return records, nil
}

func sec90PathFailedCleanStart(m *PersistentManager, status PersistentStatus, launchErr error) (PersistentStatus, error) {
	if check := persistentDeleteResourcesAbsent(status.OperationID); check != nil {
		return status, errors.Join(launchErr, check)
	}
	now := time.Now().UTC()
	status.State = "stopped"
	status.StoppedAt = &now
	status.Evidence.CleanupVerified = true
	return status, errors.Join(launchErr, writeExclusive(filepath.Join(m.p.Workspace, "persistent"), status.OperationID+".stopped.json", status))
}

func sec90PathDeleteLocked(m *PersistentManager, ctx context.Context, originalID, commandHash, deleteID string, workspaceLocked bool) (DeleteReceipt, error) {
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
	if m.session == nil && !workspaceLocked {
		lock, e := persistentProfileLock(m.p)
		if e != nil {
			return empty, e
		}
		defer lock.Close()
	}
	history, e := sec90PathHistoryForRecovery(m, "")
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

func sec90PathRetainedCount(m *PersistentManager, history map[string]PersistentStatus) (int, error) {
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

func sec90PathRestartNotDeleted(workspace string, ids ...string) error {
	dir := filepath.Join(workspace, "persistent-deletions")
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return ErrRecoveryRequired
	}
	for _, id := range ids {
		for _, suffix := range []string{".intent.json", ".receipt.json"} {
			if _, e := os.Lstat(filepath.Join(dir, id+suffix)); e == nil {
				return ErrProfileConflict
			} else if !os.IsNotExist(e) {
				return e
			}
		}
	}
	return nil
}

func sec90PathRestart(m *PersistentManager, ctx context.Context, spec RestartSpec) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := checkpointLifecycleFence(m.p.Workspace); err != nil {
		return PersistentStatus{}, err
	}
	if m.session == nil && m.guestExecPending() {
		return PersistentStatus{}, ErrBusy
	}
	var empty PersistentStatus
	if !spec.valid() {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if m.closed || m.ctx.Err() != nil {
		return empty, errors.New("runtime manager closed")
	}
	if err := checkColdOrigin(ctx, m.p.Workspace, profileHash(m.p), spec.ColdOrigin); err != nil {
		return empty, err
	}
	if m.session != nil {
		if m.active.OperationID != spec.OperationID {
			return empty, ErrBusy
		}
		if m.active.CommandSHA256 != spec.CommandSHA256 {
			return empty, ErrProfileConflict
		}
		lineage, e := readRestartLineage(m.p.Workspace)
		if e != nil {
			return empty, e
		}
		p, ok := lineage.Records[spec.OperationID]
		if !ok || snapshotHash(p.Record.Spec) != snapshotHash(spec) || !p.Launch {
			return empty, ErrProfileConflict
		}
		return m.inspectLocked(ctx)
	}
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		return empty, e
	}
	m.lock = lock
	defer func() {
		if m.session == nil {
			m.releaseLock()
		}
	}()
	history, e := sec90PathHistoryForRecovery(m, "")
	if e != nil {
		return empty, e
	}
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return empty, e
	}
	phase, exists := lineage.Records[spec.OperationID]
	if exists && (snapshotHash(phase.Record.Spec) != snapshotHash(spec) || phase.Record.ProfileSHA256 != profileHash(m.p) || !sameRuntimeProfile(phase.Record.RuntimeProfile, m.p.RuntimeProfile)) {
		return empty, ErrProfileConflict
	}
	if old, ok := history[spec.OperationID]; ok {
		if !exists || !phase.Launch || old.CommandSHA256 != spec.CommandSHA256 || old.ProfileSHA256 != profileHash(m.p) {
			return empty, ErrProfileConflict
		}
		return old, nil
	}
	if exists && phase.Launch {
		return empty, ErrRecoveryRequired
	}
	previous, ok := history[spec.PreviousOperationID]
	if !ok || previous.State != "stopped" || !previous.ValidObservation() {
		return empty, ErrRecoveryRequired
	}
	if previous.CommandSHA256 != spec.PreviousCommandSHA256 || previous.ProfileSHA256 != profileHash(m.p) {
		return empty, ErrProfileConflict
	}
	if successor, ok := lineage.Successors[spec.PreviousOperationID]; ok && successor != spec.OperationID {
		return empty, ErrProfileConflict
	}
	if spec.Generation == 2 || coldRestartRoot(ctx, m.p.Workspace, restartRecord{Spec: spec, ProfileSHA256: profileHash(m.p)}) {
		if _, ok := lineage.Records[spec.PreviousOperationID]; ok {
			return empty, ErrProfileConflict
		}
	} else {
		prior, ok := lineage.Records[spec.PreviousOperationID]
		if snapshotHash(prior.Record.Spec.ColdOrigin) != snapshotHash(spec.ColdOrigin) {
			return empty, ErrProfileConflict
		}
		if !ok || !prior.Launch || prior.Record.Spec.Generation+1 != spec.Generation || prior.Record.Spec.DiskOwnerOperationID != spec.DiskOwnerOperationID {
			return empty, ErrProfileConflict
		}
	}
	// Only this exact pre-launch handoff may be resumed. A different incomplete
	// transition is uncertainty, not permission to start another process.
	for id, p := range lineage.Records {
		if id != spec.OperationID {
			if _, ok := history[id]; !ok || !p.Launch {
				return empty, ErrRecoveryRequired
			}
		}
	}
	members, e := lineage.members(spec.OperationID)
	if !exists {
		members, e = lineage.members(spec.PreviousOperationID)
	}
	if e != nil {
		return empty, e
	}
	for _, id := range members {
		if id == spec.OperationID {
			continue
		}
		historical, ok := history[id]
		if !ok || historical.State != "stopped" || !historical.ValidObservation() || historical.ProfileSHA256 != profileHash(m.p) {
			return empty, ErrRecoveryRequired
		}
		if ancestor, linked := lineage.Records[id]; linked {
			parent, ok := history[ancestor.Record.Spec.PreviousOperationID]
			if !ancestor.Launch || !ancestor.Retired || !ok || ancestor.Record.ProfileSHA256 != historical.ProfileSHA256 || ancestor.Record.Spec.CommandSHA256 != historical.CommandSHA256 || ancestor.Record.Spec.PreviousCommandSHA256 != parent.CommandSHA256 || parent.ProfileSHA256 != historical.ProfileSHA256 {
				return empty, ErrRecoveryRequired
			}
			if e = persistentDeletedAbsent(m.p.Workspace, ancestor.Record.Spec.PreviousOperationID); e != nil {
				return empty, e
			}
		}
	}
	if e = sec90PathRestartNotDeleted(m.p.Workspace, append(members, spec.OperationID)...); e != nil {
		return empty, e
	}
	for _, id := range []string{spec.PreviousOperationID, spec.OperationID} {
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return empty, e
		}
	}
	if len(history) >= 1024 {
		return empty, ErrRecoveryRequired
	}
	deadline := time.Now().Add(90 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	runCtx, cancel := context.WithDeadline(m.ctx, deadline)
	defer cancel()
	if e = validateProfile(runCtx, m.p); e != nil {
		return empty, e
	}
	retained, e := sec90PathRetainedCount(m, history)
	if e != nil {
		return empty, e
	}
	if exists && phase.Retired {
		retained++
	}
	if e = persistentAdmission(m.p, retained, restartInodes(m.p, phase)); e != nil {
		return empty, e
	}
	if !exists {
		root, data, e := sealRetainedPair(runCtx, m.p, spec.PreviousOperationID)
		if e != nil {
			return empty, e
		}
		phase.Record = restartRecord{RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_restart", Spec: spec, ProfileSHA256: profileHash(m.p), Root: root, Data: data, PreparedAt: time.Now().UTC()}
		if e = writeRestartPhase(m.p.Workspace, spec.OperationID+".intent.json", phase.Record); e != nil {
			return empty, e
		}
	}
	if e = prepareRestartHandoff(runCtx, m.p, phase); e != nil {
		return empty, e
	}
	// The normal runtime intent and lineage launch marker are both durable before
	// any subprocess. Either surviving without terminal proof fails closed.
	if e = writeRestartPhase(m.p.Workspace, spec.OperationID+".launch.json", phase.Record); e != nil {
		return empty, e
	}
	status := PersistentStatus{RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", NetworkMode: persistentNetworkMode(m.p), OperationID: spec.OperationID, CommandSHA256: spec.CommandSHA256, ProfileSHA256: profileHash(m.p), State: "starting", StartedAt: time.Now().UTC()}
	dir := filepath.Join(m.p.Workspace, "persistent")
	if e = writeExclusive(dir, spec.OperationID+".intent.json", status); e != nil {
		return empty, e
	}
	session, e := startPreparedPersistentSession(runCtx, m.p, spec.OperationID, spec.CommandSHA256)
	if e != nil {
		m.active = status
		if session != nil {
			m.session = session
			return status, e
		}
		// Backend cleanup succeeded or failed before launch; retain the new disk
		// owner and record a failed, cleanly stopped boot only if resources are gone.
		if check := persistentDeleteResourcesAbsent(spec.OperationID); check != nil {
			return status, errors.Join(e, check)
		}
		now := time.Now().UTC()
		status.State = "stopped"
		status.StoppedAt = &now
		status.Evidence.CleanupVerified = true
		m.active = status
		return status, errors.Join(e, writeExclusive(dir, spec.OperationID+".stopped.json", status))
	}
	m.session = session
	m.active = status
	evidence, e := session.Inspect(runCtx)
	if e != nil {
		_ = sec90PathStopLocked(m)
		return m.active, e
	}
	m.active.State = "running"
	m.active.GuestBootID = evidence.GuestBootID
	m.active.Evidence = evidence
	if e = writeExclusive(dir, spec.OperationID+".started.json", m.active); e != nil {
		_ = sec90PathStopLocked(m)
		return m.active, e
	}
	return m.active, nil
}
