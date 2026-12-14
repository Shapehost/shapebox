package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RestartSpec identifies a new immutable boot of a stopped machine's retained
// disk pair. DiskOwnerOperationID is the original create operation, never a path.
type RestartSpec struct {
	ColdOrigin            *CheckpointColdOrigin `json:"cold_origin,omitempty"`
	OperationID           string                `json:"operation_id"`
	CommandSHA256         string                `json:"command_sha256"`
	PreviousOperationID   string                `json:"previous_operation_id"`
	PreviousCommandSHA256 string                `json:"previous_command_sha256"`
	DiskOwnerOperationID  string                `json:"disk_owner_operation_id"`
	Generation            int64                 `json:"generation"`
}

func (s RestartSpec) valid() bool {
	return (s.ColdOrigin == nil || (s.ColdOrigin.Valid() && s.DiskOwnerOperationID == s.ColdOrigin.ColdOperationID && s.Generation > s.ColdOrigin.ColdGeneration)) && operationPattern.MatchString(s.OperationID) && digestPattern.MatchString(s.CommandSHA256) && operationPattern.MatchString(s.PreviousOperationID) && digestPattern.MatchString(s.PreviousCommandSHA256) && operationPattern.MatchString(s.DiskOwnerOperationID) && s.OperationID != s.PreviousOperationID && s.OperationID != s.DiskOwnerOperationID && s.Generation >= 2 && s.Generation <= 1024 && (s.Generation != 2 || s.PreviousOperationID == s.DiskOwnerOperationID)
}

type retainedDiskSeal struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type restartRecord struct {
	RuntimeProfile       *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256 string                `json:"runtime_profile_sha256,omitempty"`
	Version              int                   `json:"version"`
	Scope                string                `json:"scope"`
	Spec                 RestartSpec           `json:"spec"`
	ProfileSHA256        string                `json:"profile_sha256"`
	Root                 retainedDiskSeal      `json:"root"`
	Data                 retainedDiskSeal      `json:"data"`
	PreparedAt           time.Time             `json:"prepared_at"`
}

func (r restartRecord) valid() bool {
	return validRuntimeProfile(r.RuntimeProfile, r.RuntimeProfileSHA256) && r.Version == 1 && r.Scope == "persistent_linux_restart" && r.Spec.valid() && digestPattern.MatchString(r.ProfileSHA256) && !r.PreparedAt.IsZero() && digestPattern.MatchString(r.Root.SHA256) && digestPattern.MatchString(r.Data.SHA256) && r.Root.Bytes > 0 && r.Data.Bytes > 0 && r.Root.Bytes+r.Data.Bytes <= effectiveRuntimeProfile(r.RuntimeProfile).DiskMiB<<20
}

type restartPhase struct {
	Record                               restartRecord
	Prepared, Committed, Retired, Launch bool
}
type restartLineage struct {
	Records    map[string]restartPhase
	Successors map[string]string
}

func restartDirectory(workspace string) (string, error) {
	dir := filepath.Join(workspace, "persistent-lineage")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return "", e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return "", ErrRecoveryRequired
	}
	if e = syncDir(workspace); e != nil {
		return "", e
	}
	return dir, nil
}
func readRestartLineage(workspace string) (restartLineage, error) {
	out := restartLineage{Records: map[string]restartPhase{}, Successors: map[string]string{}}
	dir := filepath.Join(workspace, "persistent-lineage")
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return out, nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return out, ErrRecoveryRequired
	}
	f, e := os.Open(dir)
	if e != nil {
		return out, e
	}
	entries, e := f.ReadDir(5121)
	f.Close()
	if e != nil && e != io.EOF {
		return out, e
	}
	if len(entries) > 5120 {
		return out, ErrRecoveryRequired
	}
	records := map[string]map[string]restartRecord{}
	for _, entry := range entries {
		name := entry.Name()
		suffix := ""
		for _, kind := range []string{".intent.json", ".prepared.json", ".successor.json", ".retired.json", ".launch.json"} {
			if strings.HasSuffix(name, kind) {
				suffix = kind
				break
			}
		}
		id := strings.TrimSuffix(name, suffix)
		if suffix == "" || !operationPattern.MatchString(id) {
			return out, ErrRecoveryRequired
		}
		raw, e := readJournalFile(filepath.Join(dir, name), true)
		if e != nil {
			return out, e
		}
		var r restartRecord
		if decode(raw, &r) != nil || !r.valid() {
			return out, ErrRecoveryRequired
		}
		expected := r.Spec.OperationID
		if suffix == ".successor.json" || suffix == ".retired.json" {
			expected = r.Spec.PreviousOperationID
		}
		if id != expected {
			return out, ErrRecoveryRequired
		}
		if records[r.Spec.OperationID] == nil {
			records[r.Spec.OperationID] = map[string]restartRecord{}
		}
		records[r.Spec.OperationID][suffix] = r
	}
	if len(records) > 1024 {
		return out, ErrRecoveryRequired
	}
	for id, parts := range records {
		intent, ok := parts[".intent.json"]
		if !ok {
			return out, ErrRecoveryRequired
		}
		for _, r := range parts {
			if !sameRestartRecord(r, intent) {
				return out, ErrRecoveryRequired
			}
		}
		p := restartPhase{Record: intent}
		_, p.Prepared = parts[".prepared.json"]
		_, p.Committed = parts[".successor.json"]
		_, p.Retired = parts[".retired.json"]
		_, p.Launch = parts[".launch.json"]
		if p.Committed && !p.Prepared || p.Retired && !p.Committed || p.Launch && !p.Retired {
			return out, ErrRecoveryRequired
		}
		previous := intent.Spec.PreviousOperationID
		if existing, ok := out.Successors[previous]; ok && existing != id {
			return out, ErrRecoveryRequired
		}
		out.Successors[previous] = id
		out.Records[id] = p
	}
	for _, p := range out.Records {
		s := p.Record.Spec
		if s.Generation == 2 || coldRestartRoot(context.Background(), workspace, p.Record) {
			if _, ok := out.Records[s.PreviousOperationID]; ok {
				return out, ErrRecoveryRequired
			}
			continue
		}
		previous, ok := out.Records[s.PreviousOperationID]
		if snapshotHash(previous.Record.Spec.ColdOrigin) != snapshotHash(s.ColdOrigin) {
			return out, ErrRecoveryRequired
		}
		if !ok || !previous.Launch || previous.Record.Spec.Generation+1 != s.Generation || previous.Record.Spec.DiskOwnerOperationID != s.DiskOwnerOperationID || previous.Record.Spec.CommandSHA256 != s.PreviousCommandSHA256 || previous.Record.ProfileSHA256 != p.Record.ProfileSHA256 || !sameRuntimeProfile(previous.Record.RuntimeProfile, p.Record.RuntimeProfile) {
			return out, ErrRecoveryRequired
		}
	}
	if e = syncDir(workspace); e != nil {
		return out, e
	}
	return out, syncDir(dir)
}
func writeRestartPhase(workspace, name string, r restartRecord) error {
	dir, e := restartDirectory(workspace)
	if e != nil {
		return e
	}
	path := filepath.Join(dir, name)
	if b, e := readJournalMode(path, true); e == nil {
		var old restartRecord
		if decode(b, &old) != nil || !sameRestartRecord(old, r) {
			return ErrProfileConflict
		}
		return syncDir(dir)
	} else if !os.IsNotExist(e) {
		return e
	}
	return writeExclusive(dir, name, r)
}

// restartNotDeleted is restartNotDeletedAt below the workspace pinned by
// path (SEC-90 slice 5b). A missing workspace holds no deletion.
func restartNotDeleted(workspace string, ids ...string) error {
	root, e := pinPersistentWorkspace(nil, workspace)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	return restartNotDeletedAt(root, ids...)
}

// restartNotDeletedAt refuses (ErrProfileConflict) if the deletion journal
// below the pinned workspace holds an intent or receipt of any of ids.
func restartNotDeletedAt(root *os.File, ids ...string) error {
	dir, e := openPersistentJournalIfExists(root, persistentDeletionFamily)
	if e != nil || dir == nil {
		return e
	}
	defer dir.Close()
	for _, id := range ids {
		for _, suffix := range []string{".intent.json", ".receipt.json"} {
			if _, e := lstatJournalAt(dir, id+suffix); e == nil {
				return ErrProfileConflict
			} else if !os.IsNotExist(e) {
				return e
			}
		}
	}
	return nil
}
func (l restartLineage) members(id string) ([]string, error) {
	if _, consumed := l.Successors[id]; consumed {
		return nil, ErrProfileConflict
	}
	ids := []string{id}
	for len(ids) <= 1024 {
		p, ok := l.Records[id]
		if !ok {
			return ids, nil
		}
		id = p.Record.Spec.PreviousOperationID
		ids = append(ids, id)
	}
	return nil, ErrRecoveryRequired
}

// Restart preserves both retained files and permanently consumes its predecessor
// before launch. After a launch boundary, only owned live state or clean terminal
// history can be replayed; an uncertain process is never adopted or relaunched.
func (m *PersistentManager) Restart(ctx context.Context, spec RestartSpec) (PersistentStatus, error) {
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
	// SEC-90 slice 5b: the history and the deletion journal are read, and the
	// lifecycle records written, below the workspace this call locked
	// (persistent_journal.go).
	ws, e := pinPersistentWorkspace(m.lock, m.p.Workspace)
	if e != nil {
		return empty, e
	}
	defer ws.Close()
	journal, e := openPersistentJournalIfExists(ws, persistentJournalName)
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
	if e = restartNotDeletedAt(ws, append(members, spec.OperationID)...); e != nil {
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
	retained, e := m.retainedCountAt(ws, history)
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
	if journal == nil {
		return empty, missingPersistentJournal(m.p.Workspace, spec.OperationID+".intent.json")
	}
	if e = writeExclusiveAt(journal, spec.OperationID+".intent.json", status); e != nil {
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
		return status, errors.Join(e, writeExclusiveAt(journal, spec.OperationID+".stopped.json", status))
	}
	m.session = session
	m.active = status
	evidence, e := session.Inspect(runCtx)
	if e != nil {
		_ = m.stopLocked()
		return m.active, e
	}
	m.active.State = "running"
	m.active.GuestBootID = evidence.GuestBootID
	m.active.Evidence = evidence
	if e = writeExclusiveAt(journal, spec.OperationID+".started.json", m.active); e != nil {
		_ = m.stopLocked()
		return m.active, e
	}
	return m.active, nil
}

func sameRestartRecord(a, b restartRecord) bool {
	if !sameRuntimeProfile(a.RuntimeProfile, b.RuntimeProfile) {
		return false
	}
	a.RuntimeProfile = nil
	b.RuntimeProfile = nil
	return snapshotHash(a) == snapshotHash(b)
}
