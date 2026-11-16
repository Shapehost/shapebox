package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"sync"
	"time"
)

type checkpointTransitionTerminalSession struct {
	ctx          context.Context
	mu           sync.Mutex
	closed       bool
	publicKey    string
	command      TransitionTerminalCommand
	preparation  TransitionTerminalPreparation
	manager      *PersistentManager
	cancel       context.CancelFunc
	done         func()
	borrowedLock bool
}

func (s *checkpointTransitionTerminalSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	if s.borrowedLock && s.manager.lock != nil {
		s.manager.lock.Close()
		s.manager.lock = nil
	}
	s.manager.mu.Unlock()
	s.done()
}

// PrepareTransitionTerminal retains exclusive local ownership until mutation or
// expiry. It is not itself terminal authority; the helper must verify a fresh
// signed grant over TransitionTerminalExecution before ExecuteTransitionTerminal.
func (f *PersistentFleet) PrepareTransitionTerminal(ctx context.Context, q TransitionTerminalPreparationRequest, publicKey string) (TransitionTerminalPreparation, error) {
	var zero TransitionTerminalPreparation
	// Explicit repair has a separate terminal-only executor; ordinary terminal
	// preparation must never infer permission to create a missing claim.
	if q.Command.RepairAuthorization != nil {
		return zero, ErrRecoveryRequired
	}
	if q.Command.Kind == "never_launched" {
		return f.prepareTransitionNeverTerminal(ctx, q, transitionNeverExecutor, CurrentCheckpointCompatibility)
	}
	if !q.ValidAt(time.Now().UTC()) || q.Command.Kind != "dead_exit" {
		return zero, ErrInvalid
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	f.mu.Lock()
	entries, err := f.entries()
	entry, ok := entries[q.Command.Resume.Identity.OperationID]
	if err != nil || !ok || entry.CommandSHA256 != q.Command.Resume.SHA256() || entry.Owner != q.Command.Resume.Manifest.Source.DiskOwnerOperationID {
		f.mu.Unlock()
		cancel()
		return zero, ErrProfileConflict
	}
	m := f.managers[entry.Owner]
	if m == nil {
		p := f.p
		p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
		p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
		p.Workspace = filepath.Join(f.dir, entry.Owner)
		p.UID = entry.RuntimeUID
		p.GID = entry.RuntimeGID
		p.PersistentNetworkMode = entry.NetworkMode
		p.networkWorkspace = f.p.Workspace
		m = &PersistentManager{ctx: f.ctx, p: p}
	}
	call, done, err := f.beginRecoveryObservationLocked(work, entry.Owner)
	f.mu.Unlock()
	if err != nil {
		cancel()
		return zero, err
	}
	m.mu.Lock()
	session := &checkpointTransitionTerminalSession{ctx: work, command: q.Command, publicKey: publicKey, manager: m, cancel: cancel, done: done}
	failed := true
	defer func() {
		if failed {
			session.closeLocked()
		}
	}()
	if m.closed || m.session != nil || call.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	if m.lock == nil {
		m.lock, err = persistentLock(m.p.Workspace)
		if err != nil {
			return zero, err
		}
		session.borrowedLock = true
	}
	graph, err := readCheckpointAccountingProjection(call, m.p)
	if err != nil {
		return zero, err
	}
	existing, found := graph.transitionTerminated[q.Command.Resume.Identity.OperationID]
	owner := graph.transitionOwners[q.Command.Resume.Manifest.Source.SuspendOperationID]
	if owner.ClaimSHA256() != q.Command.ExpectedOwnership.ClaimSHA256() {
		return zero, ErrRecoveryRequired
	}
	prepared, err := readPersistentPrepared(m.p.Workspace, q.Command.Resume.Identity.OperationID)
	if err != nil {
		return zero, err
	}
	launched, err := readPersistentLaunched(m.p.Workspace, q.Command.Resume.Identity.OperationID)
	if err != nil {
		return zero, err
	}
	if found {
		if !existing.ValidFor(q.Command) {
			return zero, ErrRecoveryRequired
		}
		if err = checkpointTransitionTerminalResources(false, q.Command.Resume.Manifest)(call, m.p, prepared, launched); err != nil {
			return zero, err
		}

	} else if q.Command.Unacknowledged != nil {
		if err = verifyTransitionUnacknowledgedAuthority(m.p.Workspace, q.Command, publicKey); err != nil {
			return zero, err
		}
		if owner.SHA256() != q.Command.ExpectedOwnership.SHA256() || !transitionDeadJournalsMatch(q.Command, m.p, prepared, launched) {
			return zero, ErrRecoveryRequired
		}
		if err = checkpointTransitionProbeResources(q.Command.Resume.Manifest)(call, m.p, prepared, launched); err != nil {
			return zero, err
		}
		fresh, readErr := readCheckpointAccountingProjection(call, m.p)
		freshPrepared, preparedErr := readPersistentPrepared(m.p.Workspace, q.Command.Resume.Identity.OperationID)
		freshLaunched, launchedErr := readPersistentLaunched(m.p.Workspace, q.Command.Resume.Identity.OperationID)
		if readErr != nil || preparedErr != nil || launchedErr != nil || fresh.transitionOwners[q.Command.Resume.Manifest.Source.SuspendOperationID].SHA256() != owner.SHA256() || !transitionDeadJournalsMatch(q.Command, m.p, freshPrepared, freshLaunched) {
			return zero, ErrRecoveryRequired
		}
	} else {
		now := time.Now().UTC()
		expires := now.Add(30 * time.Second)
		if q.ExpiresAt.Before(expires) {
			expires = q.ExpiresAt
		}
		probe := CheckpointTransitionProbe{Version: 1, ChallengeID: q.Command.OperationID, Manifest: q.Command.Resume.Manifest, Ownership: q.Command.ExpectedOwnership, IssuedAt: now, ExpiresAt: expires}
		probeContext, finish := context.WithDeadline(call, expires)
		_, err = validateCheckpointTransitionProbe(probeContext, m.p, probe, graph, checkpointTransitionProbeResources(probe.Manifest))
		finish()
		if err != nil {
			return zero, err
		}
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return zero, err
	}
	p := TransitionTerminalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: transitionDeadInventory(q.Command, prepared, launched), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if found {
		p.ExistingResultSHA256 = existing.SHA256()
	}
	if !p.ValidFor(q.Command) || call.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	session.preparation = p
	f.mu.Lock()
	if f.transitionTerminalSessions == nil {
		f.transitionTerminalSessions = map[string]*checkpointTransitionTerminalSession{}
	}
	f.transitionTerminalSessions[p.SessionID] = session
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		session.mu.Lock()
		session.closeLocked()
		session.mu.Unlock()
		f.mu.Lock()
		delete(f.transitionTerminalSessions, p.SessionID)
		f.mu.Unlock()
	}()
	return p, nil
}
func (f *PersistentFleet) ExecuteTransitionTerminal(ctx context.Context, e TransitionTerminalExecution) (TransitionTerminalResult, error) {
	var zero TransitionTerminalResult
	if e.Command.Kind == "never_launched" {
		return f.executeTransitionNeverTerminal(ctx, e, nil)
	}
	if !e.Valid() {
		return zero, ErrInvalid
	}
	f.mu.Lock()
	session := f.transitionTerminalSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if session == nil {
		return zero, ErrRecoveryRequired
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	defer session.closeLocked()
	if session.closed || session.command.SHA256() != e.Command.SHA256() || session.preparation != e.Preparation || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	validate := checkpointTransitionTerminalResources(false, e.Command.Resume.Manifest)
	if e.Command.Unacknowledged != nil {
		base := validate
		validate = func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
			if err := verifyTransitionUnacknowledgedAuthority(p.Workspace, e.Command, session.publicKey); err != nil {
				return err
			}
			return base(ctx, p, prepared, launched)
		}
	}
	return session.manager.executeTransitionDeadLocked(call, e, validate, checkpointTransitionTerminalResources(true, e.Command.Resume.Manifest))
}

func (f *PersistentFleet) LookupTransitionTerminal(ctx context.Context, c TransitionTerminalCommand) (TransitionTerminalResult, bool, error) {
	var zero TransitionTerminalResult
	if !c.Valid() {
		return zero, false, ErrInvalid
	}
	m, done, call, err := f.transitionTerminalManager(ctx, c.Resume)
	if err != nil {
		return zero, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, err = persistentLock(m.p.Workspace)
		if err != nil {
			return zero, false, err
		}
	}
	graph, err := readCheckpointAccountingProjection(call, m.p)
	if err != nil {
		return zero, false, err
	}
	result, found := graph.transitionTerminated[c.Resume.Identity.OperationID]
	if !found {
		return zero, false, nil
	}
	if !result.ValidFor(c) {
		return zero, false, ErrProfileConflict
	}
	owner := graph.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
	if result.Exit != nil {
		if owner.ResumeExit == nil || *owner.ResumeExit != *result.Exit {
			return zero, false, nil
		}
	} else if owner.UnlaunchedRetirement == nil || *owner.UnlaunchedRetirement != result.StoreRetirement() {
		return zero, false, nil
	}
	if err = persistentDeleteResourcesAbsent(c.Resume.Identity.OperationID); err != nil {
		return zero, false, err
	}
	return result, true, nil
}

// An unacknowledged child is only terminalized after its exact durable launch
// authority has expired. The trusted verifier comes from helper configuration.
func verifyTransitionUnacknowledgedAuthority(workspace string, c TransitionTerminalCommand, publicKey string) error {
	if !c.Valid() || c.Unacknowledged == nil {
		return ErrInvalid
	}
	raw, err := readJournalMode(filepath.Join(workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-execution.json"), true)
	if err != nil {
		return err
	}
	var a TransitionExecutionAuthorization
	if decode(raw, &a) != nil || !a.Valid(publicKey) || a.Execution.Request.Command.SHA256() != c.Resume.SHA256() || time.Now().UTC().Before(a.Grant.Payload.ExpiresAt) {
		return ErrRecoveryRequired
	}
	return nil
}
