package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type PersistentStatus struct {
	Shutdown             *ShutdownEvidence     `json:"shutdown,omitempty"`
	RuntimeProfile       *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256 string                `json:"runtime_profile_sha256,omitempty"`
	CommandSHA256        string                `json:"command_sha256"`
	NetworkMode          string                `json:"network_mode"`
	Version              int                   `json:"version"`
	Scope                string                `json:"scope"`
	OperationID          string                `json:"operation_id"`
	ProfileSHA256        string                `json:"profile_sha256"`
	State                string                `json:"state"`
	GuestBootID          string                `json:"guest_boot_id"`
	Evidence             Evidence              `json:"evidence"`
	StartedAt            time.Time             `json:"started_at"`
	StoppedAt            *time.Time            `json:"stopped_at,omitempty"`
}
type persistentBackend interface {
	Inspect(context.Context) (Evidence, error)
	Stop() error
}
type PersistentManager struct {
	previews       map[string]*previewConn
	desktop        *desktopConn
	fileStream     *fileStreamConn
	fileStreamCall *fileStreamCall
	execActive     *guestExecActivity
	jobCalls       map[*guestJobCall]struct{}
	jobStarts      map[string]struct{}
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	p              Profile
	session        persistentBackend
	active         PersistentStatus
	lock           *os.File
	closed         bool
	closeErr       error
	done           chan struct{}
	// suspendFailure is the typed cause of this process's last suspend that
	// failed after its intent (CKP-105 follow-up S1). It is diagnostic only:
	// LookupSuspendUnsettled reports its stage and class, and nothing reads
	// it as authority. A restarted helper has none.
	suspendFailure *suspendFailureRecord
}

func NewPersistentManager(serviceCtx context.Context, p Profile) (*PersistentManager, error) {
	p = copyPreviewPolicy(p)
	if e := recoveryAdmissionFence(p); e != nil {
		return nil, e
	}
	if e := validateProfile(serviceCtx, p); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(serviceCtx)
	m := &PersistentManager{ctx: ctx, cancel: cancel, p: p, done: make(chan struct{})}
	go m.guestExecSweep()
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		m.closed = true
		m.closeErr = m.stopLocked()
		if m.session == nil {
			m.releaseLock()
		}
		m.mu.Unlock()
		close(m.done)
	}()
	return m, nil
}
func (m *PersistentManager) Close() error {
	m.cancel()
	select {
	case <-m.done:
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.session != nil {
			return ErrRecoveryRequired
		}
		return m.closeErr
	case <-time.After(35 * time.Second):
		return ErrRecoveryRequired
	}
}
func (m *PersistentManager) Start(ctx context.Context, id, commandSHA256 string) (PersistentStatus, error) {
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
	history, e := m.history()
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
	retained, e := m.retainedCount(history)
	if e != nil {
		return PersistentStatus{}, e
	}
	if e = persistentAdmission(m.p, retained); e != nil {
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
		return m.failedCleanStart(status, e)
	}
	m.session = session
	m.active = status
	keep = true
	evidence, e := session.Inspect(startCtx)
	if e != nil {
		_ = m.stopLocked()
		return m.active, e
	}
	m.active.State = "running"
	m.active.GuestBootID = evidence.GuestBootID
	m.active.Evidence = evidence
	if e = writeExclusive(dir, id+".started.json", m.active); e != nil {
		_ = m.stopLocked()
		return m.active, e
	}
	return m.active, nil
}
func (m *PersistentManager) Inspect(ctx context.Context, id string) (PersistentStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !operationPattern.MatchString(id) {
		return PersistentStatus{}, ErrInvalid
	}
	if m.session != nil {
		if m.active.OperationID != id {
			return m.historicalLocked(id)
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
	records, e := m.history()
	if e != nil {
		return PersistentStatus{}, e
	}
	r, ok := records[id]
	if !ok {
		return r, ErrNotFound
	}
	return r, nil
}
func (m *PersistentManager) inspectLocked(ctx context.Context) (PersistentStatus, error) {
	evidence, e := m.session.Inspect(ctx)
	if e != nil {
		return m.active, e
	}
	r := m.active
	r.Evidence = evidence
	return r, nil
}
func (m *PersistentManager) Stop(ctx context.Context, id string) (PersistentStatus, error) {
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
		records, e := m.history()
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
		return m.historicalLocked(id)
	}
	e := m.stopLocked()
	return m.active, e
}

// historicalLocked uses the workspace flock already held by the active owner.
func (m *PersistentManager) historicalLocked(id string) (PersistentStatus, error) {
	if m.lock == nil {
		return PersistentStatus{}, ErrRecoveryRequired
	}
	records, e := m.history()
	if e != nil {
		return PersistentStatus{}, e
	}
	r, ok := records[id]
	if !ok {
		return r, ErrNotFound
	}
	return r, nil
}
func (m *PersistentManager) stopLocked() error {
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
func (m *PersistentManager) releaseLock() {
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
}
func (m *PersistentManager) history() (map[string]PersistentStatus, error) {
	return m.historyForRecovery("")
}

// Only explicit stopped recovery may exempt one selected unfinished operation.
func (m *PersistentManager) historyForRecovery(recoverID string) (map[string]PersistentStatus, error) {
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

func (m *PersistentManager) checkRetained(records map[string]PersistentStatus) error {
	dir := filepath.Join(m.p.Workspace, "persistent-disks")
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			return ErrRecoveryRequired
		}
		if _, ok := records[entry.Name()]; !ok {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// failedCleanStart is used only after a backend returned no live ownership and
// completed cleanup. A terminal journal is published before compute can be freed.
func (m *PersistentManager) failedCleanStart(status PersistentStatus, launchErr error) (PersistentStatus, error) {
	if check := persistentDeleteResourcesAbsent(status.OperationID); check != nil {
		return status, errors.Join(launchErr, check)
	}
	now := time.Now().UTC()
	status.State = "stopped"
	status.StoppedAt = &now
	status.Evidence.CleanupVerified = true
	return status, errors.Join(launchErr, writeExclusive(filepath.Join(m.p.Workspace, "persistent"), status.OperationID+".stopped.json", status))
}
