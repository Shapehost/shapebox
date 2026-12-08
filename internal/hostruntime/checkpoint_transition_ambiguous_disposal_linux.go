//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type checkpointTransitionAmbiguousDisposalSession struct {
	journal          *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	publicKey        string
	resources        func(context.Context, Profile, TransitionAmbiguousDisposalCommand, bool) error
	drain            *TransitionAmbiguousDrain
	mu               sync.Mutex
	closed           bool
	command          TransitionAmbiguousDisposalCommand
	preparation      TransitionAmbiguousDisposalPreparation
	manager          *PersistentManager
	tree             *resumeRetirementTree
	root, quarantine int
	intent           transitionAmbiguousDisposalIntent
	existing         *TransitionAmbiguousDisposalResult
	cancel           context.CancelFunc
	context          context.Context
	done             func()
}

func (s *checkpointTransitionAmbiguousDisposalSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.journal.Close()
	s.cancel()
	if s.tree != nil {
		s.tree.Close()
	}
	for _, fd := range []int{s.root, s.quarantine} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	if s.manager != nil {
		s.manager.mu.Unlock()
	}
	if s.done != nil {
		s.done()
	}
}
func (f *PersistentFleet) PrepareTransitionAmbiguousDisposal(ctx context.Context, q TransitionAmbiguousDisposalPreparationRequest, publicKey string) (TransitionAmbiguousDisposalPreparation, error) {
	return f.prepareTransitionAmbiguousDisposal(ctx, q, publicKey, transitionAmbiguousDisposeResources)
}
func (f *PersistentFleet) prepareTransitionAmbiguousDisposal(ctx context.Context, q TransitionAmbiguousDisposalPreparationRequest, publicKey string, resources func(context.Context, Profile, TransitionAmbiguousDisposalCommand, bool) error) (out TransitionAmbiguousDisposalPreparation, failure error) {
	stage := "request"
	defer func() {
		if failure != nil {
			failure = fmt.Errorf("checkpoint disposal preparation %s: %w", stage, failure)
		}
	}()
	if !q.ValidAt(time.Now().UTC()) {
		return out, ErrInvalid
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stopRequest := context.AfterFunc(ctx, cancel)
	defer stopRequest()
	stage = "fleet_activity"
	m, done, call, err := f.transitionTerminalManager(work, q.Command.Retirement.Command.Execution.Request.Command)
	if err != nil {
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &checkpointTransitionAmbiguousDisposalSession{manager: m, command: q.Command, publicKey: publicKey, resources: resources, cancel: cancel, context: work, root: -1, quarantine: -1, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
	failed := true
	defer func() {
		if failed {
			s.closeLocked()
		}
	}()
	if m.closed {
		return out, ErrRecoveryRequired
	}
	if m.lock == nil {
		m.lock, err = persistentProfileLock(m.p)
		if err != nil {
			return out, err
		}
	}
	stage = "retirement_history"
	// SEC-90 slice 3: the workspace is pinned before the projection is read;
	// the projection, the session's record reads and its later writes all
	// act below this descriptor.
	if err = trusted(m.p.Workspace, true); err != nil {
		return out, err
	}
	s.root, err = unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	s.journal, err = openCheckpointJournalIn(s.root, m.p.Workspace)
	if err != nil {
		return out, err
	}
	g, err := readCheckpointAccountingProjectionJ(call, s.journal, m.p)
	if err != nil {
		return out, err
	}
	if !transitionAmbiguousDisposalLocalAuthority(g, q.Command) {
		return out, ErrRecoveryRequired
	}
	id := q.Command.Retirement.Command.Execution.Request.Command.Identity.OperationID
	if err = verifyTransitionAmbiguousAuthorityIn(s.journal, m.p.Workspace, q.Command.Retirement.Command, publicKey); err != nil {
		return out, err
	}
	drain, found, err := readTransitionAmbiguousDrain(m.p.Workspace, q.Command)
	if err != nil {
		return out, err
	}
	if found {
		s.drain = &drain
		if err = verifyTransitionAmbiguousDrained(call, m.p, q.Command); err != nil {
			return out, err
		}
	} else if err = resources(call, m.p, q.Command, false); err != nil {
		return out, err
	}
	s.quarantine, err = deleteOpen(s.root, "checkpoint-transition-ambiguous-quarantine")
	if err != nil {
		return out, err
	}
	stage = "original_plan"
	raw, err := readJournalMode(filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-retirements", id+".json"), true)
	if err != nil {
		return out, err
	}
	var plan transitionAmbiguousPlan
	if decode(raw, &plan) != nil {
		return out, ErrRecoveryRequired
	}
	if plan.Version != 1 || plan.Command.SHA256() != q.Command.Retirement.Command.SHA256() || snapshotHash(plan) != q.Command.Retirement.QuarantineSHA256 {
		return out, ErrRecoveryRequired
	}
	s.intent = transitionAmbiguousDisposalIntent{Version: 1, Command: q.Command, QuarantineSHA256: snapshotHash(plan)}
	if !s.intent.validFor(q.Command) {
		return out, ErrRecoveryRequired
	}
	stage = "existing_intent"
	intentRaw, readErr := readJournalMode(filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-disposals", id+".json"), true)
	replay := readErr == nil
	if replay {
		var old transitionAmbiguousDisposalIntent
		if decode(intentRaw, &old) != nil || !old.validFor(q.Command) || snapshotHash(old) != snapshotHash(s.intent) {
			return out, ErrRecoveryRequired
		}
	} else if !os.IsNotExist(readErr) {
		return out, readErr
	}
	stage = "remaining_inventory"
	s.tree, err = retirementTree(call, s.quarantine, id, m.p.UID)
	if err == unix.ENOENT && (replay || len(plan.Objects) == 0) {
		s.tree = &resumeRetirementTree{root: -1}
		err = nil
	}
	if err != nil {
		return out, err
	}
	if !disposalMetadataMatches(plan.Objects, s.tree.Inventory(), replay) {
		return out, ErrRecoveryRequired
	}
	if err = disposalSourceCopyAbsent(s.root, id); err != nil {
		return out, err
	}
	stage = "existing_result"
	resultRaw, resultErr := s.journal.read(id+".transition-ambiguous-disposed.json", true)
	if resultErr == nil {
		var r TransitionAmbiguousDisposalResult
		if decode(resultRaw, &r) != nil || !r.ValidFor(q.Command) || !replay || len(s.tree.objects) != 0 {
			return out, ErrRecoveryRequired
		}
		s.existing = &r
	} else if !os.IsNotExist(resultErr) {
		return out, resultErr
	}
	if err = call.Err(); err != nil {
		return out, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	inventory := struct {
		CommandSHA256    string
		QuarantineSHA256 string
		Objects          []resumeRetirementObject
	}{q.Command.SHA256(), q.Command.Retirement.QuarantineSHA256, s.tree.Inventory()}
	out = TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(inventory), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if s.existing != nil {
		out.ExistingResultSHA256 = s.existing.SHA256()
	}
	if !out.ValidFor(q.Command) {
		return TransitionAmbiguousDisposalPreparation{}, ErrRecoveryRequired
	}
	s.preparation = out
	f.mu.Lock()
	if f.transitionAmbiguousDisposalSessions == nil {
		f.transitionAmbiguousDisposalSessions = map[string]*checkpointTransitionAmbiguousDisposalSession{}
	}
	f.transitionAmbiguousDisposalSessions[out.SessionID] = s
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.transitionAmbiguousDisposalSessions, out.SessionID)
		f.mu.Unlock()
	}()
	return out, nil
}
func (s *checkpointTransitionAmbiguousDisposalSession) revalidate() error {
	var named, held unix.Stat_t
	root, err := unix.Open(s.manager.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	if unix.Fstat(root, &named) != nil || unix.Fstat(s.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	if unix.Fstatat(root, "checkpoint-transition-ambiguous-quarantine", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.quarantine, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	id := s.command.Retirement.Command.Execution.Request.Command.Identity.OperationID
	err = unix.Fstatat(s.quarantine, id, &named, unix.AT_SYMLINK_NOFOLLOW)
	if len(s.tree.objects) == 0 {
		if err != unix.ENOENT {
			return ErrRecoveryRequired
		}
	} else if err != nil || unix.Fstat(s.tree.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	if err = s.tree.Revalidate(); err != nil {
		return err
	}
	return disposalSourceCopyAbsent(root, id)
}
func (f *PersistentFleet) DisposeTransitionAmbiguousCopy(ctx context.Context, e TransitionAmbiguousDisposalExecution) (TransitionAmbiguousDisposalResult, error) {
	return f.disposeTransitionAmbiguousCopy(ctx, e, nil)
}
func (f *PersistentFleet) disposeTransitionAmbiguousCopy(ctx context.Context, e TransitionAmbiguousDisposalExecution, hook func(string) error) (TransitionAmbiguousDisposalResult, error) {
	var z TransitionAmbiguousDisposalResult
	if !e.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	s := f.transitionAmbiguousDisposalSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if s == nil {
		return z, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.closeLocked()
	ctx, cancel := context.WithDeadline(ctx, e.Preparation.ExpiresAt)
	defer cancel()
	stopSession := context.AfterFunc(s.context, cancel)
	defer stopSession()
	if s.context.Err() != nil {
		return z, ErrRecoveryRequired
	}
	if s.closed || s.command.SHA256() != e.Command.SHA256() || s.preparation != e.Preparation || !time.Now().Before(e.Preparation.ExpiresAt) || ctx.Err() != nil {
		return z, ErrRecoveryRequired
	}
	if err := s.revalidate(); err != nil {
		return z, err
	}
	id := e.Command.Retirement.Command.Execution.Request.Command.Identity.OperationID
	if err := verifyTransitionAmbiguousAuthorityIn(s.journal, s.manager.p.Workspace, e.Command.Retirement.Command, s.publicKey); err != nil {
		return z, err
	}
	if s.drain != nil {
		if err := verifyTransitionAmbiguousDrained(ctx, s.manager.p, e.Command); err != nil {
			return z, err
		}
	} else if err := s.resources(ctx, s.manager.p, e.Command, false); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	fd, err := transitionEnsureDirectory(s.root, "checkpoint-transition-ambiguous-disposals")
	if err != nil {
		return z, err
	}
	unix.Close(fd)
	if err = retirementWriteExact(s.root, "checkpoint-transition-ambiguous-disposals", id+".json", s.intent); err != nil {
		return z, err
	}
	boundary := func(name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hook != nil {
			return hook(name)
		}
		return nil
	}
	if err = boundary("intent_published"); err != nil {
		return z, err
	}
	if s.existing != nil {
		return *s.existing, nil
	}
	if s.drain == nil {
		if err = s.resources(ctx, s.manager.p, e.Command, true); err != nil {
			return z, err
		}
		if err = boundary("resources_absent"); err != nil {
			return z, err
		}
		pin, _ := e.Command.Retirement.Command.Prepared.SHA256()
		drain := TransitionAmbiguousDrain{Version: 1, CommandSHA256: e.Command.SHA256(), PreparedSHA256: pin, RetirementSHA256: e.Command.Retirement.SHA256(), DrainedAt: time.Now().UTC()}
		if !drain.ValidFor(e.Command) {
			return z, ErrRecoveryRequired
		}
		if err = retirementWriteExact(s.root, "checkpoint-transition-ambiguous-disposals", id+".drained.json", drain); err != nil {
			return z, err
		}
		s.drain = &drain
		if err = boundary("drain_published"); err != nil {
			return z, err
		}
	}
	if err = verifyTransitionAmbiguousDrained(ctx, s.manager.p, e.Command); err != nil {
		return z, err
	}

	byName := map[string]resumeRetirementPinned{}
	for _, object := range s.tree.objects {
		byName[object.object.Name] = object
	}
	for i := len(s.tree.objects) - 1; i >= 0; i-- {
		object := s.tree.objects[i]
		name := object.object.Name
		parent := s.quarantine
		leaf := id
		if name != "." {
			p := filepath.Dir(name)
			var ok bool
			var entry resumeRetirementPinned
			entry, ok = byName[p]
			if !ok {
				return z, ErrRecoveryRequired
			}
			parent = entry.fd
			leaf = filepath.Base(name)
		}
		if err = boundary("before_unlink_" + name); err != nil {
			return z, err
		}
		var actual, held unix.Stat_t
		if unix.Fstatat(parent, leaf, &actual, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(object.fd, &held) != nil || actual.Dev != held.Dev || actual.Ino != held.Ino {
			return z, ErrRecoveryRequired
		}
		expected := object.object
		got := retirementStat(name, actual)
		got.SHA256 = expected.SHA256
		flags := 0
		if expected.Mode&unix.S_IFMT == unix.S_IFDIR {
			got.Bytes = expected.Bytes
			got.MtimeNS = expected.MtimeNS
			got.CtimeNS = expected.CtimeNS
			flags = unix.AT_REMOVEDIR
		} else if actual.Nlink != 1 {
			return z, ErrRecoveryRequired
		}
		if got != expected {
			return z, ErrRecoveryRequired
		}
		if err = durableNamespace(unlinkKind(flags), "payload:"+name, func() error { return unix.Unlinkat(parent, leaf, flags) }); err != nil {
			return z, err
		}
		if err = durableSyncDir(parent, "payload-dir:"+name); err != nil {
			return z, err
		}
		if err = boundary("after_unlink_" + name); err != nil {
			return z, err
		}
	}
	var absent unix.Stat_t
	if unix.Fstatat(s.quarantine, id, &absent, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return z, ErrRecoveryRequired
	}
	if err = durableSyncDir(s.quarantine, "quarantine"); err != nil {
		return z, err
	}
	// Drop all payload descriptors before publishing released storage authority.
	s.tree.Close()
	if err = boundary("objects_absent"); err != nil {
		return z, err
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt. No deadline or cancellation may turn the
	// published receipt into a reported failure; only crash injection may
	// interrupt after the stamp.
	completed, err := receiptCompletionTime(ctx, e.Preparation.ExpiresAt)
	if err != nil {
		return TransitionAmbiguousDisposalResult{}, err
	}
	z = TransitionAmbiguousDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, Drain: *s.drain, QuarantineSHA256: e.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: completed}
	if !z.ValidFor(e.Command) {
		return TransitionAmbiguousDisposalResult{}, ErrRecoveryRequired
	}
	if hook != nil {
		if err = hook("completion_stamped"); err != nil {
			return TransitionAmbiguousDisposalResult{}, err
		}
	}
	if err = retirementWriteExactAt(s.root, s.journal.fd(), id+".transition-ambiguous-disposed.json", z); err != nil {
		return TransitionAmbiguousDisposalResult{}, err
	}
	if hook != nil {
		if err = hook("receipt_published"); err != nil {
			return TransitionAmbiguousDisposalResult{}, err
		}
	}
	return z, nil
}
func (f *PersistentFleet) LookupTransitionAmbiguousDisposal(ctx context.Context, c TransitionAmbiguousDisposalCommand) (TransitionAmbiguousDisposalResult, bool, error) {
	var z TransitionAmbiguousDisposalResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, call, err := f.transitionTerminalManager(ctx, c.Retirement.Command.Execution.Request.Command)
	if err != nil {
		return z, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, err = persistentProfileLock(m.p)
		if err != nil {
			return z, false, err
		}
	}
	g, err := readCheckpointAccountingProjection(call, m.p)
	if err != nil {
		return z, false, err
	}
	r, found := g.transitionAmbiguousDisposed[c.Retirement.Command.Execution.Request.Command.Identity.OperationID]
	if !found {
		return z, false, nil
	}
	if !r.ValidFor(c) || !transitionAmbiguousDisposalLocalAuthority(g, c) {
		return z, false, ErrRecoveryRequired
	}
	if err = verifyTransitionAmbiguousDisposalHistory(m.p.Workspace, r); err != nil {
		return z, false, err
	}
	return r, true, nil
}

func transitionAmbiguousDisposalLocalAuthority(g checkpointProjection, c TransitionAmbiguousDisposalCommand) bool {
	r, ok := g.transitionAmbiguousResults[c.Retirement.Command.Execution.Request.Command.Identity.OperationID]
	if !ok || r.SHA256() != c.Retirement.SHA256() {
		return false
	}
	o, ok := g.transitionOwners[c.Retirement.Command.Execution.Request.Command.Manifest.Source.SuspendOperationID]
	return ok && o.AmbiguousRetirement != nil && *o.AmbiguousRetirement == r.StoreRetirement() && (o.Phase == "transition_ambiguous_quarantined" || o.Phase == "transition_retired")
}
