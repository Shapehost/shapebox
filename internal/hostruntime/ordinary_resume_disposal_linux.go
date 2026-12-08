//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ordinaryResumeDisposalSession struct {
	journal                  *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	priorProgress            OrdinaryResumeDisposalProgress
	mu                       sync.Mutex
	closed                   bool
	command                  OrdinaryResumeDisposalCommand
	preparation              OrdinaryResumeDisposalPreparation
	manager                  *PersistentManager
	root, source, quarantine int
	tree                     *resumeRetirementTree
	executor                 *ordinaryDisposalExecutor
	preserved                *ordinaryPreservedPins
	plan                     ordinaryDisposalPlan
	quarantined              bool
	cancel                   context.CancelFunc
	done                     func()
}

func (s *ordinaryResumeDisposalSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.journal.Close()
	s.cancel()
	if s.tree != nil {
		s.tree.Close()
	}
	if s.executor != nil {
		s.executor.file.Close()
	}
	if s.preserved != nil {
		s.preserved.close()
	}
	for _, fd := range []int{s.root, s.source, s.quarantine} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	s.manager.mu.Unlock()
	s.done()
}
func ordinaryDisposalDirectory(root int, name string) (int, error) {
	fd, err := deleteOpen(root, name)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != 0 {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	return fd, nil
}
func (f *PersistentFleet) PrepareOrdinaryResumeDisposal(ctx context.Context, q OrdinaryResumeDisposalPreparationRequest) (out OrdinaryResumeDisposalPreparation, err error) {
	if !q.ValidAt(time.Now().UTC()) {
		return out, ErrInvalid
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	m, done, call, err := f.checkpointPrelaunchManager(work, q.Command.Recovery.Command.Resume)
	if err != nil {
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &ordinaryResumeDisposalSession{command: q.Command, manager: m, root: -1, source: -1, quarantine: -1, cancel: cancel, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
	keep := false
	defer func() {
		if !keep {
			s.closeLocked()
		}
	}()
	if err = m.checkpointAbortLock(call); err != nil {
		return out, err
	}
	s.root, err = unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	// SEC-90 slice 3: the session's persistent-checkpoints records are read
	// and written below this journal, opened once below the pinned
	// workspace.
	s.journal, err = openCheckpointJournalIn(s.root, m.p.Workspace)
	if err != nil {
		return out, err
	}
	terminal, err := ordinaryDisposalTerminal(call, s.root, m, q.Command)
	if err != nil {
		return out, err
	}
	id := q.Command.Recovery.Command.Resume.Identity.OperationID
	s.priorProgress, err = ordinaryDisposalProgressAt(s.root, q.Command)
	if err != nil || !ordinaryDisposalRepairMatches(s.priorProgress, q) {
		return out, ErrRecoveryRequired
	}
	if !os.IsNotExist(s.journal.lstat(id + ".ordinary-disposed.json")) {
		return out, ErrRecoveryRequired
	} // committed results use lookup
	s.executor, err = pinOrdinaryDisposalExecutor(call, q.Command)
	if err != nil {
		return out, err
	}
	if err = ordinaryDisposalAbsent(call, m.p, q.Command); err != nil {
		return out, err
	}
	s.preserved, err = pinOrdinaryPreserved(s.root, m, q.Command)
	if err != nil {
		return out, err
	}
	s.source, err = ordinaryDisposalDirectory(s.root, "persistent-disks")
	if err != nil {
		return out, err
	}
	s.quarantine, err = ordinaryDisposalDirectory(s.root, "ordinary-resume-quarantine")
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	var plan ordinaryDisposalPlan
	readErr := ordinaryReadAt(s.root, "ordinary-resume-disposals", id+".json", &plan)
	replay := readErr == nil
	if replay && s.quarantine < 0 {
		return out, ErrRecoveryRequired
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return out, readErr
	}
	if replay && (!plan.validFor(q.Command) || !ordinaryDisposalPlanPins(plan, terminal) || snapshotHash(plan.Preserved) != snapshotHash(s.preserved.objects)) {
		return out, ErrRecoveryRequired
	}
	var st unix.Stat_t
	sourceErr := unix.Fstatat(s.source, id, &st, unix.AT_SYMLINK_NOFOLLOW)
	quarantineErr := error(unix.ENOENT)
	if s.quarantine >= 0 {
		quarantineErr = unix.Fstatat(s.quarantine, id, &st, unix.AT_SYMLINK_NOFOLLOW)
	}
	if sourceErr == nil && quarantineErr == nil || sourceErr != nil && sourceErr != unix.ENOENT || quarantineErr != nil && quarantineErr != unix.ENOENT {
		return out, ErrRecoveryRequired
	}
	if sourceErr == nil {
		s.tree, err = ordinaryDisposalTree(call, s.source, id, m.p.UID)
	} else if quarantineErr == nil && replay {
		s.quarantined = true
		s.tree, err = ordinaryDisposalTree(call, s.quarantine, id, m.p.UID)
	} else if sourceErr == unix.ENOENT && quarantineErr == unix.ENOENT && replay {
		s.quarantined = true
		s.tree = &resumeRetirementTree{root: -1}
	} else {
		return out, ErrRecoveryRequired
	}
	if err != nil {
		return out, err
	}
	if !replay {
		plan = ordinaryDisposalPlan{Version: 1, Command: q.Command, Objects: s.tree.Inventory(), Preserved: s.preserved.objects}
		if !plan.validFor(q.Command) || !ordinaryDisposalPlanPins(plan, terminal) {
			return out, ErrRecoveryRequired
		}
	} else if !disposalMetadataMatches(plan.Objects, s.tree.Inventory(), s.quarantined) {
		return out, ErrRecoveryRequired
	}
	s.plan = plan
	if err = s.revalidate(call); err != nil {
		return out, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	inventory := struct {
		Plan      string
		Remaining []resumeRetirementObject
	}{snapshotHash(plan), s.tree.Inventory()}
	out = OrdinaryResumeDisposalPreparation{Repair: q.Repair, Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(inventory), QuarantineSHA256: snapshotHash(plan), Executor: s.executor.observed, RootBytes: q.Command.Recovery.Command.Prepared.RootSize, DataBytes: q.Command.Recovery.Command.Prepared.DataSize, PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if !out.ValidFor(q.Command) || !out.PreparedAt.Before(q.ExpiresAt) {
		return OrdinaryResumeDisposalPreparation{}, ErrRecoveryRequired
	}
	preview := OrdinaryResumeDisposalExecution{Command: q.Command, Preparation: out}
	// Every later durable envelope must fit before any execution intent or unlink.
	// Use the longest RFC3339 fractional timestamp for the receipt size check.
	if !checkpointPrelaunchBounded(ordinaryDisposalExecutionIntent{Version: 1, Execution: preview}) || !checkpointPrelaunchBounded(ordinaryDisposalResultFor(preview, time.Date(2000, 1, 1, 0, 0, 0, 999999999, time.UTC))) {
		return OrdinaryResumeDisposalPreparation{}, ErrRecoveryRequired
	}
	s.preparation = out
	f.mu.Lock()
	if f.ordinaryDisposalSessions == nil {
		f.ordinaryDisposalSessions = map[string]*ordinaryResumeDisposalSession{}
	}
	f.ordinaryDisposalSessions[out.SessionID] = s
	f.mu.Unlock()
	keep = true
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.ordinaryDisposalSessions, out.SessionID)
		f.mu.Unlock()
	}()
	return out, nil
}
func (s *ordinaryResumeDisposalSession) revalidate(ctx context.Context) error {
	var held, named unix.Stat_t
	if unix.Fstat(s.root, &held) != nil || unix.Lstat(s.manager.p.Workspace, &named) != nil || held.Dev != named.Dev || held.Ino != named.Ino {
		return ErrRecoveryRequired
	}
	for _, item := range []struct {
		name string
		fd   int
	}{{"persistent-disks", s.source}, {"ordinary-resume-quarantine", s.quarantine}} {
		err := unix.Fstatat(s.root, item.name, &named, unix.AT_SYMLINK_NOFOLLOW)
		if item.fd < 0 {
			if err != unix.ENOENT {
				return ErrRecoveryRequired
			}
			continue
		}
		if err != nil || unix.Fstat(item.fd, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
			return ErrRecoveryRequired
		}
	}
	id := s.command.Recovery.Command.Resume.Identity.OperationID
	parent, other := s.source, s.quarantine
	if s.quarantined {
		parent, other = s.quarantine, s.source
	}
	if other >= 0 && unix.Fstatat(other, id, &named, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return ErrRecoveryRequired
	}
	if len(s.tree.objects) == 0 {
		if parent >= 0 && unix.Fstatat(parent, id, &named, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return ErrRecoveryRequired
		}
	} else {
		if unix.Fstatat(parent, id, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.tree.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
			return ErrRecoveryRequired
		}
		if err := s.tree.Revalidate(); err != nil {
			return err
		}
	}
	if _, err := ordinaryDisposalTerminal(ctx, s.root, s.manager, s.command); err != nil {
		return err
	}
	if err := s.executor.revalidate(ctx); err != nil {
		return err
	}
	if err := s.preserved.revalidate(s.root); err != nil {
		return err
	}
	return ordinaryDisposalAbsent(ctx, s.manager.p, s.command)
}
func (f *PersistentFleet) ExecuteOrdinaryResumeDisposal(ctx context.Context, e OrdinaryResumeDisposalExecution) (OrdinaryResumeDisposalResult, error) {
	return f.executeOrdinaryResumeDisposal(ctx, e, nil)
}
func (f *PersistentFleet) executeOrdinaryResumeDisposal(ctx context.Context, e OrdinaryResumeDisposalExecution, hook func(string) error) (out OrdinaryResumeDisposalResult, err error) {
	if !e.Valid() {
		return out, ErrInvalid
	}
	f.mu.Lock()
	s := f.ordinaryDisposalSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if s == nil {
		return out, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.closeLocked()
	if s.closed || s.command.SHA256() != e.Command.SHA256() || s.preparation != e.Preparation || !time.Now().Before(e.Preparation.ExpiresAt) {
		return out, ErrRecoveryRequired
	}
	if err = s.revalidate(ctx); err != nil {
		return out, err
	}
	boundary := func(point string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hook != nil {
			return hook(point)
		}
		return nil
	}
	stage, err := retirementEnsureDirectory(s.root, "ordinary-resume-disposals")
	if err != nil {
		return out, err
	}
	unix.Close(stage)
	if s.quarantine < 0 {
		s.quarantine, err = retirementEnsureDirectory(s.root, "ordinary-resume-quarantine")
		if err != nil {
			return out, err
		}
	}
	id := e.Command.Recovery.Command.Resume.Identity.OperationID
	current, progressErr := ordinaryDisposalProgressAt(s.root, e.Command)
	if progressErr != nil || current != s.priorProgress {
		return out, ErrRecoveryRequired
	}
	record := ordinaryDisposalExecutionIntent{Version: 1, Execution: e, PriorExecutionAbsent: !e.Preparation.Repair.IsZero() && !s.priorProgress.ExecutionPresent}
	if err = retirementWriteExactFrom(s.root, "ordinary-resume-disposals", ordinaryDisposalExecutionName(id, e.Preparation.Repair.Generation), record, "ordinary-resume-disposals"); err != nil {
		return out, err
	}
	if err = boundary("execution_intent_published"); err != nil {
		return out, err
	}
	if err = retirementWriteExactFrom(s.root, "ordinary-resume-disposals", id+".json", s.plan, "ordinary-resume-disposals"); err != nil {
		return out, err
	}
	if err = boundary("intent_published"); err != nil {
		return out, err
	}
	if !s.quarantined {
		if err = s.revalidate(ctx); err != nil {
			return out, err
		}
		if err = durableNamespace("rename", "quarantine", func() error { return unix.Renameat2(s.source, id, s.quarantine, id, unix.RENAME_NOREPLACE) }); err != nil {
			return out, err
		}
		s.quarantined = true
		if err = durableSyncDir(s.source, "quarantine-source"); err != nil {
			return out, err
		}
		if err = durableSyncDir(s.quarantine, "quarantine"); err != nil {
			return out, err
		}
		// Rename changes only the root directory ctime. Pin that exact change before
		// subsequent unlink checks; the immutable original plan remains unchanged.
		var st unix.Stat_t
		if unix.Fstat(s.tree.root, &st) != nil {
			return out, ErrRecoveryRequired
		}
		s.tree.objects[0].object.CtimeNS = st.Ctim.Nano()
	} else {
		// Replay found the tree already quarantined. The earlier rename may
		// have outlived its process or a failed fsync, so make it durable
		// before payload unlinks and the receipt depend on it.
		if err = durableSyncDir(s.source, "quarantine-source"); err != nil {
			return out, err
		}
		if s.quarantine >= 0 {
			if err = durableSyncDir(s.quarantine, "quarantine"); err != nil {
				return out, err
			}
		}
	}
	if err = boundary("quarantine_renamed"); err != nil {
		return out, err
	}
	if err = s.revalidate(ctx); err != nil {
		return out, err
	}
	byName := map[string]resumeRetirementPinned{}
	for _, object := range s.tree.objects {
		byName[object.object.Name] = object
	}
	for i := len(s.tree.objects) - 1; i >= 0; i-- {
		object := s.tree.objects[i]
		name := object.object.Name
		parent, leaf := s.quarantine, id
		if name != "." {
			entry, ok := byName[filepath.Dir(name)]
			if !ok {
				return out, ErrRecoveryRequired
			}
			parent, leaf = entry.fd, filepath.Base(name)
		}
		if err = boundary("before_unlink_" + name); err != nil {
			return out, err
		}
		var actual, held unix.Stat_t
		if unix.Fstatat(parent, leaf, &actual, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(object.fd, &held) != nil || actual.Dev != held.Dev || actual.Ino != held.Ino {
			return out, ErrRecoveryRequired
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
			return out, ErrRecoveryRequired
		}
		if got != expected {
			return out, ErrRecoveryRequired
		}
		if err = durableNamespace(unlinkKind(flags), "payload:"+name, func() error { return unix.Unlinkat(parent, leaf, flags) }); err != nil {
			return out, err
		}
		if err = durableSyncDir(parent, "payload-dir:"+name); err != nil {
			return out, err
		}
		if err = boundary("after_unlink_" + name); err != nil {
			return out, err
		}
	}
	var st unix.Stat_t
	if unix.Fstatat(s.quarantine, id, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return out, ErrRecoveryRequired
	}
	if err = durableSyncDir(s.quarantine, "quarantine"); err != nil {
		return out, err
	}
	s.tree.Close()
	if err = boundary("objects_absent"); err != nil {
		return out, err
	}
	if err = s.preserved.revalidate(s.root); err != nil {
		return out, err
	}
	if err = s.executor.revalidate(ctx); err != nil {
		return out, err
	}
	if err = ordinaryDisposalAbsent(ctx, s.manager.p, e.Command); err != nil {
		return out, err
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt. No deadline or cancellation may turn the
	// published receipt into a reported failure; only crash injection may
	// interrupt after the stamp.
	completed, err := receiptCompletionTime(ctx, e.Preparation.ExpiresAt)
	if err != nil {
		return OrdinaryResumeDisposalResult{}, err
	}
	out = ordinaryDisposalResultFor(e, completed)
	if !e.AcceptsResult(out) {
		return OrdinaryResumeDisposalResult{}, ErrRecoveryRequired
	}
	if hook != nil {
		if err = hook("completion_stamped"); err != nil {
			return OrdinaryResumeDisposalResult{}, err
		}
	}
	if err = retirementWriteExactAtFrom(s.root, s.journal.fd(), id+".ordinary-disposed.json", out, "ordinary-resume-disposals"); err != nil {
		return OrdinaryResumeDisposalResult{}, err
	}
	if hook != nil {
		if err = hook("receipt_published"); err != nil {
			return OrdinaryResumeDisposalResult{}, err
		}
	}
	return out, nil
}
func (f *PersistentFleet) LookupOrdinaryResumeDisposal(ctx context.Context, c OrdinaryResumeDisposalCommand) (out OrdinaryResumeDisposalResult, found bool, err error) {
	if !c.Valid() {
		return out, false, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Recovery.Command.Resume)
	if err != nil {
		return out, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.checkpointAbortLock(call); err != nil {
		return out, false, err
	}
	root, err := unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, false, err
	}
	defer unix.Close(root)
	id := c.Recovery.Command.Resume.Identity.OperationID
	if err = ordinaryReadAt(root, "persistent-checkpoints", id+".ordinary-disposed.json", &out); os.IsNotExist(err) {
		return OrdinaryResumeDisposalResult{}, false, nil
	} else if err != nil || !out.ValidFor(c) {
		return OrdinaryResumeDisposalResult{}, false, ErrRecoveryRequired
	}
	if _, err = ordinaryDisposalTerminal(call, root, m, c); err != nil {
		return OrdinaryResumeDisposalResult{}, false, err
	}
	progress, progressErr := ordinaryDisposalProgressAt(root, c)
	if progressErr != nil || !progress.ExecutionPresent || progress.LastExecutionSHA256 != out.ExecutionSHA256 {
		return OrdinaryResumeDisposalResult{}, false, ErrRecoveryRequired
	}
	if err = verifyOrdinaryDisposalHistory(m.p.Workspace, out); err != nil {
		return OrdinaryResumeDisposalResult{}, false, err
	}
	var plan ordinaryDisposalPlan
	if ordinaryReadAt(root, "ordinary-resume-disposals", id+".json", &plan) != nil {
		return OrdinaryResumeDisposalResult{}, false, ErrRecoveryRequired
	}
	pins, err := pinOrdinaryPreserved(root, m, c)
	if err != nil {
		return OrdinaryResumeDisposalResult{}, false, err
	}
	defer pins.close()
	if snapshotHash(pins.objects) != snapshotHash(plan.Preserved) {
		return OrdinaryResumeDisposalResult{}, false, ErrRecoveryRequired
	}
	if err = pins.revalidate(root); err != nil {
		return OrdinaryResumeDisposalResult{}, false, err
	}
	if err = ordinaryDisposalAbsent(call, m.p, c); err != nil {
		return OrdinaryResumeDisposalResult{}, false, err
	}
	return out, true, nil
}

func ordinaryDisposalResultFor(e OrdinaryResumeDisposalExecution, completed time.Time) OrdinaryResumeDisposalResult {
	return OrdinaryResumeDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), TerminalFenceSHA256: e.Command.Recovery.FenceSHA256, QuarantineSHA256: e.Preparation.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: e.Preparation.RootBytes, RemovedDataBytes: e.Preparation.DataBytes, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: completed}
}
