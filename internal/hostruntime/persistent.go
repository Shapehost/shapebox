package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"sort"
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
	// An ordinary authorized shutdown began publishing its intent but has not
	// supplied valid bound evidence. Only the original attempt may clear
	// this flag, under mu. A restarted manager still needs durable proof.
	unfinishedShutdown bool

	// suspendFailure is the typed cause of this process's last suspend that
	// failed after its intent (CKP-105 follow-up S1). It is diagnostic only:
	// LookupSuspendUnsettled reports its stage and class, and nothing reads
	// it as authority. A restarted helper has none.
	suspendFailure *suspendFailureRecord
}

func NewPersistentManager(serviceCtx context.Context, p Profile) (*PersistentManager, error) {
	return newPersistentManagerWith(serviceCtx, p, profileWorkspace)
}

// newPersistentManagerWith is NewPersistentManager with the profile's check
// of its workspace given (validateProfileWith): the fleet's manager build
// checks the owner workspace on descriptors (SEC-90 slice 5g).
func newPersistentManagerWith(serviceCtx context.Context, p Profile, workspace func(Profile) error) (*PersistentManager, error) {
	p = copyPreviewPolicy(p)
	if e := recoveryAdmissionFence(p); e != nil {
		return nil, e
	}
	if e := validateProfileWith(serviceCtx, p, workspace); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(serviceCtx)
	m := &PersistentManager{ctx: ctx, cancel: cancel, p: p, done: make(chan struct{})}
	go m.guestExecSweep()
	go m.closeOnCancel()
	return m, nil
}

func (m *PersistentManager) closeOnCancel() {
	<-m.ctx.Done()
	m.mu.Lock()
	m.closed = true
	m.closeErr = m.stopLocked()
	if m.session == nil {
		m.releaseLock()
	}
	m.mu.Unlock()
	close(m.done)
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
	// SEC-90 slice 5b: the history is read, and the records written, below
	// the workspace this call locked (persistent_journal.go).
	root, e := pinPersistentWorkspace(m.lock, m.p.Workspace)
	if e != nil {
		return PersistentStatus{}, e
	}
	defer root.Close()
	journal, e := openPersistentJournalIfExists(root, persistentJournalName)
	if e != nil {
		return PersistentStatus{}, e
	}
	defer func() { journal.Close() }()
	history, e := m.historyAt(journal, "")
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
	restored, e := restorePreparedAt(ctx, root, m.p, id, commandSHA256)
	if e != nil {
		return PersistentStatus{}, e
	}
	if !restored {
		if e = m.checkRetained(history); e != nil {
			return PersistentStatus{}, e
		}
	}
	startCtx, preflight, cancel := persistentLaunchContexts(m.ctx, ctx)
	defer cancel()
	if e = validateProfileWith(preflight, m.p, profileWorkspace); e != nil {
		return PersistentStatus{}, e
	}
	retained, e := m.retainedCountAt(root, history)
	if e != nil {
		return PersistentStatus{}, e
	}
	if e = persistentAdmission(m.p, retained, persistentBootInodes(m.p, restored)); e != nil {
		return PersistentStatus{}, e
	}
	if e = launchAdmissionError(ctx, startCtx); e != nil {
		return PersistentStatus{}, e
	}
	// LNX-01: a retry after an interrupted first start finds the directory
	// already created but possibly not durable in the workspace, so the
	// parent barrier runs on every start, not only after a fresh mkdir.
	dir, e := ensurePersistentJournal(root, persistentJournalName, journal)
	if e != nil {
		return PersistentStatus{}, e
	}
	journal = dir
	if e = syncJournalDir(root); e != nil {
		return PersistentStatus{}, e
	}
	status := PersistentStatus{CommandSHA256: commandSHA256, NetworkMode: persistentNetworkMode(m.p), RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: id, ProfileSHA256: profileHash(m.p), State: "starting", StartedAt: time.Now().UTC()}
	if e = launchAdmissionError(ctx, startCtx); e != nil {
		return PersistentStatus{}, e
	}
	if e = writeExclusiveAt(dir, id+".intent.json", status); e != nil {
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
		return m.failedCleanStart(dir, status, e)
	}
	m.session = session
	m.active = status
	keep = true
	evidence, e := inspectLaunch(startCtx, session)
	if e != nil {
		return m.failedLiveLaunchLocked(e)
	}
	m.active.State = "running"
	m.active.GuestBootID = evidence.GuestBootID
	m.active.Evidence = evidence
	if e = writeExclusiveAt(dir, id+".started.json", m.active); e != nil {
		return m.failedLiveLaunchLocked(e)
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
	records, e := m.historyLocked(lock, "")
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
		records, e := m.historyLocked(lock, "")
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
	if e := m.stopLocked(); e != nil {
		return PersistentStatus{}, e
	}
	return m.active, nil
}

// historicalLocked uses the workspace flock already held by the active owner.
func (m *PersistentManager) historicalLocked(id string) (PersistentStatus, error) {
	if m.lock == nil {
		return PersistentStatus{}, ErrRecoveryRequired
	}
	records, e := m.historyLocked(m.lock, "")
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
	if m.unfinishedShutdown {
		// Closing must still fence the child. Even successful physical
		// cleanup cannot replace missing shutdown evidence or free the lock.
		if m.session != nil {
			return errors.Join(ErrRecoveryRequired, m.session.Stop())
		}
		return ErrRecoveryRequired
	}
	if handled, err := m.stopCheckpointLocked(); handled {
		return err
	}
	if m.session == nil {
		return nil
	}
	return m.publishStopLocked(nil)
}

// An authorized shutdown owns its session and fence through both journal
// barriers. Keep the result off the active observation until the terminal
// is durable. A generic stop may resume its own earlier cleanup.
func (m *PersistentManager) publishStopLocked(shutdown *ShutdownEvidence) error {
	// SEC-90 slice 5b: the stop records are written below the workspace the
	// owner lock holds (persistent_journal.go).
	root, dir, journalErr := m.lifecycleJournal()
	if root != nil {
		if shutdown == nil {
			root.Close()
		} else {
			defer root.Close()
		}
	}
	if dir != nil {
		defer dir.Close()
	}
	name := m.active.OperationID + ".stop-intent.json"
	if journalErr == nil {
		if _, e := lstatJournalAt(dir, name); os.IsNotExist(e) {
			intent := m.active
			intent.Shutdown = nil
			journalErr = writeExclusiveAt(dir, name, intent)
		} else if e != nil {
			journalErr = e
		} else if shutdown != nil {
			// A fresh authorized stop cannot adopt another attempt's intent.
			journalErr = errors.Join(ErrRecoveryRequired, os.ErrExist)
		}
	}
	// Even a failed journal write must not abandon the child during shutdown.
	if e := m.session.Stop(); e != nil {
		return errors.Join(journalErr, e)
	}
	if shutdown == nil {
		m.session = nil
	}
	if journalErr != nil {
		return journalErr
	}
	// A synced record in a displaced journal cannot settle an authorized
	// stop. Check the directory under the owner lock after cleanup and
	// again after syncing the terminal, before releasing ownership.
	if shutdown != nil && sameJournalEntry(root, persistentJournalName, dir) != nil {
		return ErrRecoveryRequired
	}
	now := time.Now().UTC()
	terminal := m.active
	if shutdown != nil {
		terminal.Shutdown = shutdown
	}
	terminal.State = "stopped"
	terminal.StoppedAt = &now
	terminal.Evidence.CleanupVerified = true
	if e := writeExclusiveAt(dir, terminal.OperationID+".stopped.json", terminal); e != nil {
		return e
	}
	if shutdown != nil && sameJournalEntry(root, persistentJournalName, dir) != nil {
		return ErrRecoveryRequired
	}
	m.active = terminal
	if shutdown != nil {
		m.session = nil
		m.unfinishedShutdown = false
	}
	m.releaseLock()
	return nil
}

// lifecycleJournal returns the pinned workspace and its lifecycle journal.
// Keep both descriptors through publication so the original directory entry
// can be checked without reopening the workspace by path.
func (m *PersistentManager) lifecycleJournal() (*os.File, *os.File, error) {
	root, e := pinPersistentWorkspace(m.lock, m.p.Workspace)
	if e != nil {
		return nil, nil, e
	}
	dir, e := openPersistentJournal(root, persistentJournalName)
	if e != nil {
		root.Close()
		return nil, nil, e
	}
	return root, dir, nil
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
// The journal is read below the workspace pinned from the owner lock the
// manager holds, or by path when it holds none.
func (m *PersistentManager) historyForRecovery(recoverID string) (map[string]PersistentStatus, error) {
	return m.historyLocked(m.lock, recoverID)
}

// historyLocked reads the history below the workspace pinned from lock (by
// path when lock is nil). A missing workspace holds no history.
func (m *PersistentManager) historyLocked(lock *os.File, recoverID string) (map[string]PersistentStatus, error) {
	root, e := pinPersistentWorkspace(lock, m.p.Workspace)
	if os.IsNotExist(e) {
		return m.historyAt(nil, recoverID)
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	dir, e := openPersistentJournalIfExists(root, persistentJournalName)
	if e != nil {
		return nil, e
	}
	if dir != nil {
		defer dir.Close()
	}
	return m.historyAt(dir, recoverID)
}

// historyAt reads the lifecycle journal below its descriptor dir (opened by
// openPersistentJournalIfExists, which made the path form's directory checks
// on it); nil is a missing journal.
func (m *PersistentManager) historyAt(dir *os.File, recoverID string) (map[string]PersistentStatus, error) {
	records := map[string]PersistentStatus{}
	if dir == nil {
		if m.session != nil {
			return nil, ErrRecoveryRequired
		}
		return records, nil
	}
	names, e := listJournalAt(dir, persistentJournalEntries+1)
	if e != nil {
		return nil, e
	}
	if len(names) > persistentJournalEntries {
		return nil, ErrRecoveryRequired
	}
	sort.Strings(names)
	// LNX-01: Start creates this directory before its first intent, so a
	// crash between the two leaves it empty. Records are never removed: an
	// empty directory, like an absent one, holds no history.
	if len(names) == 0 {
		if m.session != nil {
			return nil, ErrRecoveryRequired
		}
		return records, nil
	}
	intents := map[string]PersistentStatus{}
	all := map[string]PersistentStatus{}
	for _, n := range names {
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
		raw, e := readJournalModeAt(dir, n, false)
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
func (m *PersistentManager) failedCleanStart(dir *os.File, status PersistentStatus, launchErr error) (PersistentStatus, error) {
	if check := persistentDeleteResourcesAbsent(status.OperationID); check != nil {
		return status, errors.Join(launchErr, check)
	}
	now := time.Now().UTC()
	status.State = "stopped"
	status.StoppedAt = &now
	status.Evidence.CleanupVerified = true
	if err := writeExclusiveAt(dir, status.OperationID+".stopped.json", status); err != nil {
		return PersistentStatus{}, errors.Join(launchErr, err)
	}
	return status, launchErr
}

// The launch failed after the manager took ownership. Only a successful
// stop can turn that failure into a durable terminal observation.
func (m *PersistentManager) failedLiveLaunchLocked(launchErr error) (PersistentStatus, error) {
	if err := m.stopLocked(); err != nil {
		return PersistentStatus{}, errors.Join(launchErr, err)
	}
	return m.active, launchErr
}
