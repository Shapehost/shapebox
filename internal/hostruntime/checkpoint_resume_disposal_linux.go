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

type checkpointResumeDisposalSession struct {
	journal          *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	mu               sync.Mutex
	closed           bool
	command          CheckpointResumeDisposalCommand
	preparation      CheckpointResumeDisposalPreparation
	manager          *PersistentManager
	tree             *resumeRetirementTree
	root, quarantine int
	intent           resumeDisposalIntent
	existing         *CheckpointResumeDisposalResult
	cancel           context.CancelFunc
	done             func()
}

func (s *checkpointResumeDisposalSession) closeLocked() {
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
func disposalMetadataMatches(original, remaining []resumeRetirementObject, replay bool) bool {
	expected := map[string]resumeRetirementObject{}
	for _, o := range original {
		if _, ok := expected[o.Name]; ok {
			return false
		}
		expected[o.Name] = o
	}
	if !replay && len(original) != len(remaining) {
		return false
	}
	for _, actual := range remaining {
		old, ok := expected[actual.Name]
		if !ok {
			return false
		}
		if old.Mode&unix.S_IFMT == unix.S_IFDIR {
			if replay {
				actual.Bytes = old.Bytes
				actual.MtimeNS = old.MtimeNS
				actual.CtimeNS = old.CtimeNS
			} else if old.Name == "." {
				actual.CtimeNS = old.CtimeNS
			}
		}
		if actual != old {
			return false
		}
	}
	return true
}
func disposalLocalAuthority(g checkpointProjection, c CheckpointResumeDisposalCommand) bool {
	r, ok := g.resumeRetired[c.Retirement.Command.Resume.Identity.OperationID]
	if !ok || r.SHA256() != c.Retirement.SHA256() {
		return false
	}
	o := g.owners[c.Retirement.Command.Resume.Manifest.Source.SuspendOperationID]
	for _, old := range o.RetiredAttempts {
		if old == c.Retirement.StoreRetirement() {
			return true
		}
	}
	return false
}
func (f *PersistentFleet) PrepareCheckpointResumeDisposal(ctx context.Context, q CheckpointResumeDisposalPreparationRequest) (out CheckpointResumeDisposalPreparation, failure error) {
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
	m, done, call, err := f.checkpointPrelaunchManager(work, q.Command.Retirement.Command.Resume)
	if err != nil {
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &checkpointResumeDisposalSession{manager: m, command: q.Command, cancel: cancel, root: -1, quarantine: -1, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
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
	g, err := readCheckpointProjectionIn(call, s.journal, m.p)
	if err != nil {
		return out, err
	}
	if !disposalLocalAuthority(g, q.Command) {
		return out, ErrRecoveryRequired
	}
	id := q.Command.Retirement.Command.Resume.Identity.OperationID
	if err = persistentDeleteResourcesAbsent(id); err != nil {
		return out, err
	}
	if err = retirementNetworkAbsent(call, m.p, q.Command.Retirement.Command.Resume); err != nil {
		return out, err
	}
	s.quarantine, err = deleteOpen(s.root, "checkpoint-resume-quarantine")
	if err != nil {
		return out, err
	}
	stage = "original_plan"
	raw, err := readJournalMode(filepath.Join(m.p.Workspace, "checkpoint-resume-retirements", id+".json"), true)
	if err != nil {
		return out, err
	}
	var plan resumeRetirementPlan
	if decode(raw, &plan) != nil {
		return out, ErrRecoveryRequired
	}
	if plan.Version != 1 || plan.Command.SHA256() != q.Command.Retirement.Command.SHA256() || snapshotHash(plan) != q.Command.Retirement.QuarantineSHA256 {
		return out, ErrRecoveryRequired
	}
	s.intent = resumeDisposalIntent{Version: 1, Command: q.Command, QuarantineSHA256: snapshotHash(plan)}
	if !s.intent.validFor(q.Command) {
		return out, ErrRecoveryRequired
	}
	stage = "existing_intent"
	intentRaw, readErr := readJournalMode(filepath.Join(m.p.Workspace, "checkpoint-resume-disposals", id+".json"), true)
	replay := readErr == nil
	if replay {
		var old resumeDisposalIntent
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
	resultRaw, resultErr := s.journal.read(id+".resume-disposed.json", true)
	if resultErr == nil {
		var r CheckpointResumeDisposalResult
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
	out = CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(inventory), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if s.existing != nil {
		out.ExistingResultSHA256 = s.existing.SHA256()
	}
	if !out.ValidFor(q.Command) {
		return CheckpointResumeDisposalPreparation{}, ErrRecoveryRequired
	}
	s.preparation = out
	f.mu.Lock()
	if f.resumeDisposalSessions == nil {
		f.resumeDisposalSessions = map[string]*checkpointResumeDisposalSession{}
	}
	f.resumeDisposalSessions[out.SessionID] = s
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.resumeDisposalSessions, out.SessionID)
		f.mu.Unlock()
	}()
	return out, nil
}
func disposalSourceCopyAbsent(root int, id string) error {
	parent, err := deleteOpen(root, "persistent-disks")
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstatat(parent, id, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return ErrRecoveryRequired
	}
	return nil
}
func (s *checkpointResumeDisposalSession) revalidate() error {
	var named, held unix.Stat_t
	root, err := unix.Open(s.manager.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	if unix.Fstat(root, &named) != nil || unix.Fstat(s.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	if unix.Fstatat(root, "checkpoint-resume-quarantine", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.quarantine, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	id := s.command.Retirement.Command.Resume.Identity.OperationID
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
func (f *PersistentFleet) DisposeCheckpointResume(ctx context.Context, e CheckpointResumeDisposalExecution) (CheckpointResumeDisposalResult, error) {
	return f.disposeCheckpointResume(ctx, e, nil)
}
func (f *PersistentFleet) disposeCheckpointResume(ctx context.Context, e CheckpointResumeDisposalExecution, hook func(string) error) (CheckpointResumeDisposalResult, error) {
	var z CheckpointResumeDisposalResult
	if !e.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	s := f.resumeDisposalSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if s == nil {
		return z, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.closeLocked()
	if s.closed || s.command.SHA256() != e.Command.SHA256() || s.preparation != e.Preparation || !time.Now().Before(e.Preparation.ExpiresAt) || ctx.Err() != nil {
		return z, ErrRecoveryRequired
	}
	if err := s.revalidate(); err != nil {
		return z, err
	}
	id := e.Command.Retirement.Command.Resume.Identity.OperationID
	if err := persistentDeleteResourcesAbsent(id); err != nil {
		return z, err
	}
	if err := retirementNetworkAbsent(ctx, s.manager.p, e.Command.Retirement.Command.Resume); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	fd, err := retirementEnsureDirectory(s.root, "checkpoint-resume-disposals")
	if err != nil {
		return z, err
	}
	unix.Close(fd)
	if err = retirementWriteExact(s.root, "checkpoint-resume-disposals", id+".json", s.intent); err != nil {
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
		return CheckpointResumeDisposalResult{}, err
	}
	z = CheckpointResumeDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, QuarantineSHA256: e.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: completed}
	if !z.ValidFor(e.Command) {
		return CheckpointResumeDisposalResult{}, ErrRecoveryRequired
	}
	if hook != nil {
		if err = hook("completion_stamped"); err != nil {
			return CheckpointResumeDisposalResult{}, err
		}
	}
	if err = retirementWriteExactAt(s.root, s.journal.fd(), id+".resume-disposed.json", z); err != nil {
		return CheckpointResumeDisposalResult{}, err
	}
	if hook != nil {
		if err = hook("receipt_published"); err != nil {
			return CheckpointResumeDisposalResult{}, err
		}
	}
	return z, nil
}
func (f *PersistentFleet) LookupCheckpointResumeDisposal(ctx context.Context, c CheckpointResumeDisposalCommand) (CheckpointResumeDisposalResult, bool, error) {
	var z CheckpointResumeDisposalResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Retirement.Command.Resume)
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
	g, err := readCheckpointProjection(call, m.p)
	if err != nil {
		return z, false, err
	}
	r, found := g.resumeDisposed[c.Retirement.Command.Resume.Identity.OperationID]
	if !found {
		return z, false, nil
	}
	if !r.ValidFor(c) || !disposalLocalAuthority(g, c) {
		return z, false, ErrRecoveryRequired
	}
	if err = verifyResumeDisposalHistory(m.p.Workspace, r); err != nil {
		return z, false, err
	}
	return r, true, nil
}
