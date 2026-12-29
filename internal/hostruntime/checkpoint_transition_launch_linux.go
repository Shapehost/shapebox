//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"path/filepath"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type checkpointTransitionResumeSession struct {
	mu                       sync.Mutex
	closed                   bool
	context                  context.Context
	cancel                   context.CancelFunc
	done                     func()
	manager                  *PersistentManager
	borrowedLock             bool
	request                  TransitionResumePreparationRequest
	preparation              TransitionResumePreparation
	publicKey                string
	observe                  qualificationProvenanceObserver
	provenance               *transitionProvenancePins
	payload                  *transitionPayloadPins
	rootProfile, laneProfile Profile
	entry                    fleetEntry
}

func (s *checkpointTransitionResumeSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	s.payload.Close()
	s.provenance.Close()
	if s.borrowedLock && s.manager.lock != nil {
		s.manager.lock.Close()
		s.manager.lock = nil
	}
	s.manager.mu.Unlock()
	s.done()
}

// PrepareTransitionResume retains exact source/payload/provenance pins. It does
// not create a target route, claim a checkpoint, or authorize a runnable child.
func (f *PersistentFleet) PrepareTransitionResume(ctx context.Context, q TransitionResumePreparationRequest, publicKey string, policy PolicyObserver) (out TransitionResumePreparation, failure error) {
	if policy == nil {
		return out, ErrInvalid
	}
	// CKP-108: each observation step names itself, so a refused guard says
	// which one failed (host generation, delegation, envelope, preflight
	// policy or compatibility probe).
	host := func(ctx context.Context, p Profile) (HostGeneration, error) {
		g, err := observeHostGenerationWithCgroups(ctx, p, func(ctx context.Context, p Profile) (uint64, uint64, error) {
			device, inode, err := verifyDelegatedCgroups(ctx, p)
			return device, inode, withHostDetail("helper cgroup delegation", err)
		})
		return g, withHostDetail("host generation", err)
	}
	preflight := func(ctx context.Context, helper string) (string, error) {
		digest, err := policy(ctx, helper)
		return digest, withHostDetail("preflight policy", err)
	}
	observe := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		g, err := policyGenerationFrom(host, preflight)(ctx, p)
		if err != nil {
			return g, checkpoint.Compatibility{}, err
		}
		c, err := CurrentCheckpointCompatibility(ctx, p)
		return g, c, withHostDetail("checkpoint compatibility", err)
	}
	return f.prepareTransitionResumeObserved(ctx, q, publicKey, observe)
}

// The observer is helper-owned; only package tests substitute host observation.
func (f *PersistentFleet) prepareTransitionResumeObserved(ctx context.Context, q TransitionResumePreparationRequest, publicKey string, observe qualificationProvenanceObserver) (out TransitionResumePreparation, failure error) {
	// CKP-12: name the failed step with a fixed stage; the error and its
	// errors.Is behavior are unchanged.
	stage := "transition_validation"
	defer func() { failure = checkpointResumeFailure(stage, failure) }()
	if ctx.Err() != nil || !q.ValidAt(time.Now().UTC()) || observe == nil || publicKey == "" {
		return out, ErrInvalid
	}
	if _, ok := ctx.Value(resourceEnvelopeKey{}).(resourceEnvelopeConfig); !ok {
		return out, ErrInvalid
	}
	work, cancel := context.WithDeadline(context.WithoutCancel(ctx), q.ExpiresAt)
	stopRequest := context.AfterFunc(ctx, cancel)
	defer stopRequest()
	stage = "transition_route"
	f.mu.Lock()
	entries, err := f.entries()
	source := q.Command.Manifest.Source
	entry, exists := entries[source.StartOperationID]
	if err != nil || !exists || entry.Owner != source.DiskOwnerOperationID || entry.CommandSHA256 != source.StartCommandSHA256 || f.closed || f.qualification == nil {
		f.mu.Unlock()
		cancel()
		return out, ErrRecoveryRequired
	}
	if _, exists = entries[q.Command.Identity.OperationID]; exists {
		f.mu.Unlock()
		cancel()
		return out, ErrRecoveryRequired
	}
	// R3 (docs/fleet-route-retention.md §3.3): a retired transition route
	// is never "not yet routed".
	if f.refuseRetiredRouteReuse(entries, q.Command.Identity.OperationID) != nil {
		f.mu.Unlock()
		cancel()
		return out, ErrRecoveryRequired
	}
	stage = "fleet_activity"
	call, done, err := f.beginRecoveryObservationLocked(work, entry.Owner)
	if err != nil {
		f.mu.Unlock()
		cancel()
		return out, err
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
	stage = "transition_provenance"
	provenance, err := f.resolveTransitionProvenanceLocked(call, q.Command, publicKey, observe)
	root, lane := f.p, f.qualification.profile
	f.mu.Unlock()
	if err != nil {
		done()
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &checkpointTransitionResumeSession{context: call, cancel: cancel, done: done, manager: m, request: q, publicKey: publicKey, observe: observe, provenance: provenance, rootProfile: root, laneProfile: lane, entry: entry}
	failed := true
	defer func() {
		if failed {
			s.closeLocked()
		}
	}()
	stage = "manager_ownership"
	if m.closed || (m.session != nil && !m.retainedExitedSourceLocked(q.Command.Manifest, q.Command.ManifestSHA256)) || q.Command.ProfileSHA256 != profileHash(m.p) {
		return out, ErrRecoveryRequired
	}
	stage = "manager_fence"
	if m.lock == nil {
		m.lock, err = persistentProfileLock(m.p)
		if err != nil {
			return out, err
		}
		s.borrowedLock = true
	}
	stage = "transition_source_fence"
	if err = transitionLaunchSourceFence(call, m.p, q.Command, false); err != nil {
		return out, err
	}
	stage = "transition_absence"
	if err = transitionNeverAbsent(m.p.Workspace, q.Command.Identity.OperationID); err != nil {
		return out, err
	}
	if err = persistentDeletedAbsent(m.p.Workspace, q.Command.Identity.OperationID); err != nil {
		return out, err
	}
	if err = transitionNeverNetworkAbsent(call, m.p, q.Command); err != nil {
		return out, err
	}
	stage = "transition_payload"
	s.payload, err = pinTransitionPayload(call, m.p.Workspace, q.Command.Manifest)
	if err != nil {
		return out, err
	}
	stage = "transition_provenance"
	if err = s.provenance.revalidate(call, root, lane, q.Command, observe); err != nil {
		return out, err
	}
	stage = "transition_session"
	now := time.Now().UTC()
	if !q.ValidAt(now) || call.Err() != nil {
		return out, ErrRecoveryRequired
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	e := q.Command.Evidence
	out = TransitionResumePreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), SourceProvenanceSHA256: e.Source.ProvenanceSHA256, TargetProvenanceSHA256: e.Target.ProvenanceSHA256, CurrentRootSHA256: e.Target.Root.hash(), CurrentLaneSHA256: e.Target.Qualification.hash(), PayloadInventorySHA256: s.payload.InventorySHA256(), PreparedAt: now, ExpiresAt: q.ExpiresAt}
	if !out.ValidFor(q) {
		return TransitionResumePreparation{}, ErrInvalid
	}
	s.preparation = out
	f.mu.Lock()
	if f.transitionResumeSessions == nil {
		f.transitionResumeSessions = map[string]*checkpointTransitionResumeSession{}
	}
	f.transitionResumeSessions[out.SessionID] = s
	activityDone := s.done
	s.done = func() { f.mu.Lock(); delete(f.transitionResumeSessions, out.SessionID); f.mu.Unlock(); activityDone() }
	f.mu.Unlock()
	failed = false
	go func() { <-call.Done(); s.mu.Lock(); defer s.mu.Unlock(); s.closeLocked() }()
	return out, nil
}

// ExecuteTransitionResume consumes one retained preparation. Durable interrupted
// claims are recovery-only; retrying this API never starts a second child.
func (f *PersistentFleet) ExecuteTransitionResume(ctx context.Context, a TransitionExecutionAuthorization) (out TransitionResumeResult, failure error) {
	// CKP-12: name the failed step with a fixed stage. The launch core and
	// the runtime boot tag their own steps; the first tag in the chain wins.
	stage := "transition_session"
	defer func() { failure = checkpointResumeFailure(stage, failure) }()
	e := a.Execution
	c := e.Request.Command
	f.mu.Lock()
	s := f.transitionResumeSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if s == nil {
		return out, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.closed || s.preparation != e.Preparation || s.request.SHA256() != e.Request.SHA256() || !a.ValidAt(s.publicKey, time.Now().UTC()) {
		return out, ErrRecoveryRequired
	}
	defer s.closeLocked()
	call, cancel := context.WithCancel(s.context)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	m := s.manager
	// SEC-90 slice 3: the source fence's projections, the execution record
	// and the launch's intent and receipt all act below one journal
	// descriptor.
	stage = "transition_journal"
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return out, err
	}
	defer j.Close()
	stage = "transition_session"
	verify := func(claimed bool) error {
		return transitionLaunchVerify(call, func() bool { return a.ValidAt(s.publicKey, time.Now().UTC()) },
			func() error { return s.provenance.revalidate(call, s.rootProfile, s.laneProfile, c, s.observe) },
			func() error { return s.payload.Revalidate(call) },
			func() error { return transitionLaunchSourceFenceIn(call, j, m.p, c, claimed) })
	}
	if err = verify(false); err != nil {
		return out, err
	}
	// Reserve the complete target budget before any durable checkpoint claim.
	stage = "fleet_entries"
	f.mu.Lock()
	entries, err := f.entries()
	want := s.entry
	want.OperationID = c.Identity.OperationID
	want.CommandSHA256 = c.SHA256()
	want.RestoreManifestSHA256 = ""
	if err == nil {
		_, err = f.routeIdentityAt(nil, entries, want.OperationID)
	}
	if _, exists := entries[want.OperationID]; exists {
		stage, err = "transition_route", ErrRecoveryRequired
	} else if err == nil && f.refuseRetiredRouteReuse(entries, want.OperationID) != nil {
		// W5: a retired transition route is never routed again.
		stage, err = "transition_route", ErrRecoveryRequired
	}
	if err == nil && !f.closed {
		stage = "fleet_capacity"
		_, _, usage, usageErr := f.resourceUsage(entries)
		err = usageErr
		if err == nil {
			usage.VCPUs += c.Manifest.Resources.VCPUs
			usage.MemoryMiB += c.Manifest.Resources.MemoryBudgetMiB()
			usage.DiskMiB += c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64
			if !usage.fits(f.limits) {
				err = ErrBusy
			} else {
				err = f.qualificationResourceCapacity(usage.MemoryMiB, usage.DiskMiB)
			}
		}
	} else if err == nil {
		err = ErrRecoveryRequired
	}
	if err == nil {
		stage = "fleet_runtime"
		err = f.acquireRuntime()
	}
	if err == nil {
		stage = "fleet_capacity"
		err = f.rootHistoryAdmission()
	}
	if err == nil {
		stage = "transition_journal"
		err = j.write(c.Identity.OperationID+".transition-execution.json", a)
	}
	if err == nil {
		err = f.writeRoute(want.OperationID, want)
	}
	f.mu.Unlock()
	if err != nil {
		return out, err
	}
	if err = verify(false); err != nil {
		return out, err
	}

	return m.executeTransitionResumeLockedIn(call, j, a, s.payload, verify, func(ctx context.Context, p Profile, c TransitionResumeCommand, pins *transitionPayloadPins, guard func(context.Context) error) (persistentBackend, error) {
		backend, err := startTransitionCheckpointPinned(ctx, p, c, pins, guard)
		if backend != nil {
			s.borrowedLock = false
			f.mu.Lock()
			f.managers[want.Owner] = m
			f.mu.Unlock()
		}
		return backend, err
	})
}

// transitionLaunchVerify is the launch's re-validation, run before the
// claim, after it and in the boot's before-spawn guard. It tags each refusal
// with its transition stage (CKP-12), so a refusal from inside the boot still
// names the transition step; the error and errors.Is are unchanged.
func transitionLaunchVerify(call context.Context, authorized func() bool, provenance, payload, fence func() error) error {
	if call.Err() != nil {
		return checkpointResumeFailure("transition_session", call.Err())
	}
	if !authorized() {
		return checkpointResumeFailure("transition_authority", ErrRecoveryRequired)
	}
	if err := provenance(); err != nil {
		return checkpointResumeFailure("transition_provenance", err)
	}
	if err := payload(); err != nil {
		return checkpointResumeFailure("transition_payload", err)
	}
	if err := fence(); err != nil {
		return checkpointResumeFailure("transition_source_fence", err)
	}
	if !authorized() {
		return checkpointResumeFailure("transition_authority", ErrRecoveryRequired)
	}
	return nil
}

func (m *PersistentManager) executeTransitionResumeLocked(call context.Context, a TransitionExecutionAuthorization, payload *transitionPayloadPins, verify func(bool) error, start func(context.Context, Profile, TransitionResumeCommand, *transitionPayloadPins, func(context.Context) error) (persistentBackend, error)) (out TransitionResumeResult, failure error) {
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return out, checkpointResumeFailure("manager_receipt", err)
	}
	defer j.Close()
	return m.executeTransitionResumeLockedIn(call, j, a, payload, verify, start)
}

// executeTransitionResumeLockedIn reads the execution record and writes the
// resume intent and receipt below the journal j its caller holds (SEC-90
// slice 3).
func (m *PersistentManager) executeTransitionResumeLockedIn(call context.Context, j *checkpointJournal, a TransitionExecutionAuthorization, payload *transitionPayloadPins, verify func(bool) error, start func(context.Context, Profile, TransitionResumeCommand, *transitionPayloadPins, func(context.Context) error) (persistentBackend, error)) (out TransitionResumeResult, failure error) {
	stage := "manager_receipt"
	defer func() { failure = checkpointResumeFailure(stage, failure) }()
	e := a.Execution
	c := e.Request.Command
	raw, readErr := j.read(c.Identity.OperationID+".transition-execution.json", true)
	var recorded TransitionExecutionAuthorization
	if readErr != nil || decode(raw, &recorded) != nil || snapshotHash(recorded) != snapshotHash(a) {
		return out, ErrRecoveryRequired
	}
	if err := verify(false); err != nil {
		return out, err
	}
	// As checkpoint cleanup does, drop the retained exited source session of a
	// same-helper suspend before the claim: no claim coexists with a session.
	// If the launch stops earlier, the never-launched terminal accepts it.
	stage = "manager_source"
	if err := m.releaseRetainedExitedSourceLocked(c.Manifest, c.ManifestSHA256); err != nil {
		return out, err
	}
	stage = "manager_open"
	store, err := m.openOwnedCheckpointStore()
	if err != nil {
		return out, err
	}
	defer store.Close()
	stage = "manager_claim"
	_, fresh, err := store.ClaimTransitionResume(call, c.Manifest.CheckpointID, c.ManifestSHA256, c.Proof, c.ResumeIdentity(), c.CurrentCompatibility)
	if err != nil {
		return out, err
	}
	if !fresh {
		return out, ErrRecoveryRequired
	}
	stage = "manager_intent"
	if err = j.write(c.Identity.OperationID+".transition-resume-intent.json", c); err != nil {
		return out, err
	}
	if err = verify(true); err != nil {
		return out, err
	}
	stage = "backend_start"
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(m.p), NetworkMode: c.Manifest.Source.NetworkMode, RuntimeProfile: cloneRuntimeProfile(&c.Manifest.Resources), RuntimeProfileSHA256: c.Manifest.Resources.SHA256(), State: "resuming", StartedAt: time.Now().UTC()}
	backend, err := start(call, m.p, c, payload, func(context.Context) error { return verify(true) })
	if backend != nil {
		defer func() {
			if failure == nil {
				return
			}
			// Failed launch/receipt delivery is never converted into running
			// success. Stop the owned child but retain protected resources for
			// the separately signed terminal lifecycle.
			real, ok := backend.(*persistentSession)
			if !ok {
				failure = errors.Join(failure, ErrRecoveryRequired)
				return
			}
			if err := real.stopOwnedProcess(); err != nil {
				failure = errors.Join(failure, err)
				return
			}
			if real.jailfd >= 0 {
				unix.Close(real.jailfd)
				real.jailfd = -1
			}
			m.session = nil
		}()
		m.session = backend
		m.active = status
	}
	if err != nil {
		return out, err
	}
	stage = "backend_contract"
	runtime, ok := backend.(persistentCheckpointBackend)
	if !ok {
		return out, ErrRecoveryRequired
	}
	stage = "manager_inspect"
	evidence, err := backend.Inspect(call)
	if err != nil {
		return out, err
	}
	stage = "runtime_identity"
	identity, err := runtime.CheckpointRuntimeIdentity(call)
	if err != nil {
		return out, err
	}
	stage = "result_validation"
	status.State = "running"
	status.Evidence = evidence
	status.GuestBootID = evidence.GuestBootID
	out = TransitionResumeResult{Version: 1, ExecutionSHA256: e.SHA256(), Command: c, Status: status, Runtime: identity, CompletedAt: time.Now().UTC()}
	if !out.ValidForExecution(e) {
		return TransitionResumeResult{}, ErrRecoveryRequired
	}
	stage = "resume_receipt"
	if _, err = store.RecordTransitionRunning(call, c.Manifest.CheckpointID, c.ManifestSHA256, c.ResumeIdentity(), identity); err != nil {
		return TransitionResumeResult{}, err
	}
	if err = j.write(c.Identity.OperationID+".transition-resumed.json", out); err != nil {
		return TransitionResumeResult{}, err
	}
	m.active = status
	return out, nil
}
