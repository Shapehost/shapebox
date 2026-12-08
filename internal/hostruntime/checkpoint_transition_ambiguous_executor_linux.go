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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type checkpointTransitionAmbiguousSession struct {
	journal                              *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	publicKey                            string
	observe                              func(context.Context, Profile, TransitionAmbiguousCommand, bool) (TransitionAmbiguousAbsence, error)
	helperPath                           string
	mu                                   sync.Mutex
	closed                               bool
	preparation                          TransitionAmbiguousPreparation
	command                              TransitionAmbiguousCommand
	manager                              *PersistentManager
	store                                *checkpoint.Store
	tree                                 *resumeRetirementTree
	binary                               *resumeRetirementTree
	root, sourceParent, quarantineParent int
	sourceName                           string
	plan                                 transitionAmbiguousPlan
	existing                             *TransitionAmbiguousResult
	cancel                               context.CancelFunc
	context                              context.Context
	done                                 func()
}

func (s *checkpointTransitionAmbiguousSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.journal.Close()
	s.cancel()
	if s.store != nil {
		s.store.Close()
	}
	if s.tree != nil {
		s.tree.Close()
	}
	if s.binary != nil {
		s.binary.Close()
	}
	for _, fd := range []int{s.root, s.sourceParent, s.quarantineParent} {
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

func (f *PersistentFleet) PrepareTransitionAmbiguous(ctx context.Context, q TransitionAmbiguousPreparationRequest, publicKey string) (TransitionAmbiguousPreparation, error) {
	return f.prepareTransitionAmbiguous(ctx, q, transitionNeverExecutor, publicKey, observeTransitionAmbiguousLocation)
}
func (f *PersistentFleet) ExecuteTransitionAmbiguous(ctx context.Context, e TransitionAmbiguousExecution) (TransitionAmbiguousResult, error) {
	return f.executeTransitionAmbiguous(ctx, e, nil)
}

func (f *PersistentFleet) prepareTransitionAmbiguous(ctx context.Context, q TransitionAmbiguousPreparationRequest, audit func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error), publicKey string, observe func(context.Context, Profile, TransitionAmbiguousCommand, bool) (TransitionAmbiguousAbsence, error)) (out TransitionAmbiguousPreparation, failure error) {
	stage := "policy"
	defer func() {
		if failure != nil {
			failure = fmt.Errorf("checkpoint retirement preparation %s: %w", stage, failure)
		}
	}()
	var z TransitionAmbiguousPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	executor, e := audit(ctx, q.Command.Execution.Request.Command)
	helperPath := executor.Path
	if e != nil {
		return z, e
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stopRequest := context.AfterFunc(ctx, cancel)
	defer stopRequest()
	stage = "fleet_activity"
	m, done, call, e := f.transitionTerminalManager(work, q.Command.Execution.Request.Command)
	if e != nil {
		cancel()
		return z, e
	}
	m.mu.Lock()
	s := &checkpointTransitionAmbiguousSession{manager: m, command: q.Command, publicKey: publicKey, observe: observe, helperPath: helperPath, cancel: cancel, context: work, root: -1, sourceParent: -1, quarantineParent: -1, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
	failed := true
	defer func() {
		if failed {
			s.closeLocked()
		}
	}()
	if e = m.checkpointAbortLock(call); e != nil {
		return z, e
	}
	if m.session != nil {
		return z, ErrRecoveryRequired
	}
	// SEC-90 slice 3: the workspace is pinned before the projection is read;
	// the projection, the session's record reads and its later writes all
	// act below this descriptor.
	if e = trusted(m.p.Workspace, true); e != nil {
		return z, e
	}
	s.root, e = unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return z, e
	}
	s.journal, e = openCheckpointJournalIn(s.root, m.p.Workspace)
	if e != nil {
		return z, e
	}
	graph, err := readCheckpointAccountingProjectionJ(call, s.journal, m.p)
	if err != nil || graph.transitionResumes[q.Command.Execution.Request.Command.Identity.OperationID].SHA256() != q.Command.Execution.Request.Command.SHA256() {
		return z, ErrRecoveryRequired
	}
	stage = "authority"
	if e = verifyTransitionAmbiguousAuthorityIn(s.journal, m.p.Workspace, q.Command, publicKey); e != nil {
		return z, e
	}
	parent, e := unix.Open(filepath.Dir(helperPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return z, e
	}
	s.binary, e = retirementTree(call, parent, filepath.Base(helperPath), 0)
	unix.Close(parent)
	if e != nil {
		return z, e
	}
	if len(s.binary.objects) != 1 || s.binary.objects[0].object.Device != executor.Object.Device || s.binary.objects[0].object.Inode != executor.Object.Inode || s.binary.objects[0].object.Mode&0022 != 0 || s.binary.objects[0].object.SHA256 != q.Command.Execution.Request.Command.Evidence.Target.Root.HelperSHA256 {
		return z, ErrRecoveryRequired
	}
	stage = "workspace"
	s.sourceParent, e = deleteOpen(s.root, "persistent-disks")
	if e != nil && e != unix.ENOENT {
		return z, e
	}
	id := q.Command.Execution.Request.Command.Identity.OperationID
	planDir := filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-retirements")
	if _, err := os.Lstat(planDir); err == nil {
		if err = trusted(planDir, true); err != nil {
			return z, err
		}
	} else if !os.IsNotExist(err) {
		return z, err
	}
	stage = "prior_plan"
	raw, readErr := readJournalMode(filepath.Join(planDir, id+".json"), true)
	if readErr == nil {
		if decode(raw, &s.plan) != nil || s.plan.Version != 1 || s.plan.Command.SHA256() != q.Command.SHA256() {
			return z, ErrProfileConflict
		}
	} else if !os.IsNotExist(readErr) {
		return z, readErr
	}
	stage = "quarantine_inventory"
	quarantine := filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-quarantine")
	s.quarantineParent, e = deleteOpen(s.root, "checkpoint-transition-ambiguous-quarantine")
	if e != nil && e != unix.ENOENT {
		return z, e
	}
	if e == nil {
		if e = trusted(quarantine, true); e != nil {
			return z, e
		}
	}
	treeParent := s.sourceParent
	s.sourceName = id
	var source, dest unix.Stat_t
	var se error = unix.ENOENT
	if s.sourceParent >= 0 {
		se = unix.Fstatat(s.sourceParent, id, &source, unix.AT_SYMLINK_NOFOLLOW)
	}
	var de error = unix.ENOENT
	if s.quarantineParent >= 0 {
		de = unix.Fstatat(s.quarantineParent, id, &dest, unix.AT_SYMLINK_NOFOLLOW)
	}
	if se == unix.ENOENT && de == unix.ENOENT {
		return z, ErrRecoveryRequired
	} else {
		if se == unix.ENOENT && de == nil && readErr == nil {
			treeParent = s.quarantineParent
			s.sourceName = ""
		} else if se != nil || de != unix.ENOENT {
			return z, ErrRecoveryRequired
		}
		s.tree, e = retirementTree(call, treeParent, id, m.p.UID)
		if e != nil {
			return z, e
		}
	}
	if _, e = observe(call, m.p, q.Command, s.sourceName == ""); e != nil {
		return z, e
	}
	if e = verifyTransitionAmbiguousAuthorityIn(s.journal, m.p.Workspace, q.Command, publicKey); e != nil {
		return z, e
	}
	objects := s.tree.Inventory()
	if readErr == nil {
		if !sameRetirementObjects(s.plan.Objects, objects, s.sourceName == "") {
			return z, ErrRecoveryRequired
		}
	} else {
		s.plan = transitionAmbiguousPlan{Version: 1, Command: q.Command, Objects: objects, RetainedDiskMiB: (s.tree.bytes + (1 << 20) - 1) >> 20}
	}
	if !checkpointPrelaunchBounded(s.plan) || s.plan.RetainedDiskMiB < 0 || s.plan.RetainedDiskMiB > q.Command.Execution.Request.Command.Manifest.Resources.MemoryMiB+q.Command.Execution.Request.Command.Manifest.Resources.DiskMiB+64 {
		return z, ErrRecoveryRequired
	}
	stage = "prior_receipt"
	receiptRaw, re := s.journal.read(id+".transition-ambiguous.json", true)
	if re == nil {
		var r TransitionAmbiguousResult
		if decode(receiptRaw, &r) != nil || !r.ValidFor(q.Command) || r.QuarantineSHA256 != snapshotHash(s.plan) || r.RetainedDiskMiB != s.plan.RetainedDiskMiB {
			return z, ErrRecoveryRequired
		}
		s.existing = &r
	} else if !os.IsNotExist(re) {
		return z, re
	}
	stage = "artifact_store"
	s.store, e = m.openOwnedCheckpointStore()
	if e != nil {
		return z, e
	}
	owner, found, e := s.store.LookupTransitionOwnership(call, q.Command.Execution.Request.Command.Manifest.CheckpointID, q.Command.Execution.Request.Command.ManifestSHA256)
	if e != nil || !found || owner.ClaimSHA256() != q.Command.ExpectedOwnership.ClaimSHA256() {
		return z, ErrRecoveryRequired
	}
	if s.existing == nil && owner.SHA256() != q.Command.ExpectedOwnership.SHA256() {
		return z, ErrRecoveryRequired
	}
	if s.existing != nil && owner.SHA256() != q.Command.ExpectedOwnership.SHA256() && (owner.AmbiguousRetirement == nil || *owner.AmbiguousRetirement != s.existing.StoreRetirement()) {
		return z, ErrRecoveryRequired
	}
	if e = call.Err(); e != nil {
		return z, e
	}
	stage = "session"
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return z, e
	}
	z = TransitionAmbiguousPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(s.plan), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if s.existing != nil {
		z.ExistingResultSHA256 = s.existing.SHA256()
	}
	if !z.ValidFor(q.Command) {
		return TransitionAmbiguousPreparation{}, ErrRecoveryRequired
	}
	s.preparation = z
	f.mu.Lock()
	if f.transitionAmbiguousSessions == nil {
		f.transitionAmbiguousSessions = map[string]*checkpointTransitionAmbiguousSession{}
	}
	f.transitionAmbiguousSessions[z.SessionID] = s
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.transitionAmbiguousSessions, z.SessionID)
		f.mu.Unlock()
	}()
	return z, nil
}
func (f *PersistentFleet) executeTransitionAmbiguous(ctx context.Context, e TransitionAmbiguousExecution, hook func(string) error) (TransitionAmbiguousResult, error) {
	var z TransitionAmbiguousResult
	if !e.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	s := f.transitionAmbiguousSessions[e.Preparation.SessionID]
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
	if err := s.revalidateNames(); err != nil {
		return z, err
	}
	if len(s.tree.objects) == 0 {
		var st unix.Stat_t
		for _, parent := range []int{s.sourceParent, s.quarantineParent} {
			if parent >= 0 && unix.Fstatat(parent, e.Command.Execution.Request.Command.Identity.OperationID, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return z, ErrRecoveryRequired
			}
		}
	}
	if err := s.tree.Revalidate(); err != nil {
		return z, err
	}
	// Root helper binary remains open. The tree root can be a regular file here.
	var st unix.Stat_t
	if unix.Fstat(s.binary.objects[0].fd, &st) != nil {
		return z, ErrRecoveryRequired
	}
	binary := s.binary.objects[0].object
	binary.SHA256 = ""
	if retirementStat(".", st) != binary {
		return z, ErrRecoveryRequired
	}
	if err := verifyTransitionAmbiguousAuthorityIn(s.journal, s.manager.p.Workspace, e.Command, s.publicKey); err != nil {
		return z, err
	}
	if _, err := s.observe(ctx, s.manager.p, e.Command, s.sourceName == ""); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	id := e.Command.Execution.Request.Command.Identity.OperationID
	for _, name := range []string{"checkpoint-transition-ambiguous-retirements", "checkpoint-transition-ambiguous-quarantine"} {
		fd, err := transitionEnsureDirectory(s.root, name)
		if err != nil {
			return z, err
		}
		unix.Close(fd)
	}
	if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".transition-ambiguous-intent.json", e.Command); err != nil {
		return z, err
	}
	if hook != nil {
		if err := hook("fence_published"); err != nil {
			return z, err
		}
	}
	if s.quarantineParent < 0 {
		var err error
		s.quarantineParent, err = deleteOpen(s.root, "checkpoint-transition-ambiguous-quarantine")
		if err != nil {
			return z, err
		}
	}
	if err := retirementWriteExact(s.root, "checkpoint-transition-ambiguous-retirements", id+".json", s.plan); err != nil {
		return z, err
	}
	if hook != nil {
		if err := hook("plan_published"); err != nil {
			return z, err
		}
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if s.sourceName != "" {
		var actual unix.Stat_t
		if unix.Fstatat(s.sourceParent, id, &actual, unix.AT_SYMLINK_NOFOLLOW) != nil || uint64(actual.Dev) != s.plan.Objects[0].Device || actual.Ino != s.plan.Objects[0].Inode {
			return z, ErrRecoveryRequired
		}
		if err := durableNamespace("rename", "quarantine", func() error {
			return unix.Renameat2(s.sourceParent, id, s.quarantineParent, id, unix.RENAME_NOREPLACE)
		}); err != nil {
			return z, err
		}
	}
	// Both parents are fsynced on every pass, including a replay that found
	// the tree already quarantined: the earlier rename may have outlived its
	// process or failed fsync only in the page cache, and the receipt and
	// ownership commit below must not outlive it.
	if s.sourceParent >= 0 && durableSyncDir(s.sourceParent, "quarantine-source") != nil || s.quarantineParent >= 0 && durableSyncDir(s.quarantineParent, "quarantine") != nil {
		return z, ErrRecoveryRequired
	}
	if len(s.tree.objects) > 0 {
		var destination, held unix.Stat_t
		if unix.Fstatat(s.quarantineParent, id, &destination, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.tree.root, &held) != nil || destination.Dev != held.Dev || destination.Ino != held.Ino {
			return z, ErrRecoveryRequired
		}
		if s.sourceParent >= 0 && unix.Fstatat(s.sourceParent, id, &destination, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return z, ErrRecoveryRequired
		}
	}
	if hook != nil {
		if err := hook("quarantine_renamed"); err != nil {
			return z, err
		}
	}
	if err := s.tree.revalidate(true); err != nil {
		return z, err
	}
	absence, err := s.observe(ctx, s.manager.p, e.Command, true)
	if err != nil {
		return z, err
	}
	if err = verifyTransitionAmbiguousAuthorityIn(s.journal, s.manager.p.Workspace, e.Command, s.publicKey); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if s.existing != nil {
		z = *s.existing
	} else {
		// CKP-18: the deadline is decided once, against the completion
		// stamp, before the durable receipt. Neither the receipt nor the
		// ownership commit that completes it may then fail on the deadline.
		completed, err := receiptCompletionTime(ctx, e.Preparation.ExpiresAt)
		if err != nil {
			return TransitionAmbiguousResult{}, err
		}
		z = TransitionAmbiguousResult{Version: 1, Command: e.Command, Preparation: e.Preparation, Absence: absence, QuarantineSHA256: snapshotHash(s.plan), RetainedDiskMiB: s.plan.RetainedDiskMiB, CompletedAt: completed}
		if !z.ValidFor(e.Command) {
			return TransitionAmbiguousResult{}, ErrRecoveryRequired
		}
		if hook != nil {
			if err := hook("completion_stamped"); err != nil {
				return TransitionAmbiguousResult{}, err
			}
		}
		if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".transition-ambiguous.json", z); err != nil {
			return TransitionAmbiguousResult{}, err
		}
	}
	if hook != nil {
		if err := hook("receipt_published"); err != nil {
			return TransitionAmbiguousResult{}, err
		}
	}
	commit, cancel := afterReceiptContext(ctx)
	defer cancel()
	if _, err := s.store.RecordTransitionAmbiguousRetirement(commit, e.Command.Execution.Request.Command.Manifest.CheckpointID, e.Command.Execution.Request.Command.ManifestSHA256, e.Command.Execution.Request.Command.ResumeIdentity(), z.StoreRetirement()); err != nil {
		return TransitionAmbiguousResult{}, err
	}
	if hook != nil {
		if err := hook("ownership_committed"); err != nil {
			return TransitionAmbiguousResult{}, err
		}
	}
	return z, nil
}
func (s *checkpointTransitionAmbiguousSession) revalidateNames() error {
	var named, held unix.Stat_t
	root, e := unix.Open(s.manager.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	if unix.Fstat(root, &named) != nil || unix.Fstat(s.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	for _, pair := range []struct {
		name string
		fd   int
	}{{"persistent-disks", s.sourceParent}, {"checkpoint-transition-ambiguous-quarantine", s.quarantineParent}} {
		e := unix.Fstatat(root, pair.name, &named, unix.AT_SYMLINK_NOFOLLOW)
		if pair.fd < 0 {
			if e != unix.ENOENT {
				return ErrRecoveryRequired
			}
			continue
		}
		if e != nil || unix.Fstat(pair.fd, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
			return ErrRecoveryRequired
		}
	}
	if len(s.tree.objects) > 0 {
		parent := s.sourceParent
		if s.sourceName == "" {
			parent = s.quarantineParent
		}
		if parent < 0 || unix.Fstatat(parent, s.command.Execution.Request.Command.Identity.OperationID, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.tree.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
			return ErrRecoveryRequired
		}
	}
	fd, e := unix.Open(s.helperPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &named) != nil || unix.Fstat(s.binary.objects[0].fd, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
		return ErrRecoveryRequired
	}
	return nil
}

// verifyTransitionAmbiguousAuthorityIn reads and checks the journal's
// records below the descriptor j holds (SEC-90 slice 3).
func verifyTransitionAmbiguousAuthorityIn(j *checkpointJournal, workspace string, c TransitionAmbiguousCommand, publicKey string) error {
	if !c.Valid() {
		return ErrInvalid
	}
	id := c.Execution.Request.Command.Identity.OperationID
	raw, err := j.read(id+".transition-execution.json", true)
	if err != nil {
		return err
	}
	var a TransitionExecutionAuthorization
	if decode(raw, &a) != nil || !a.Valid(publicKey) || a.Execution.SHA256() != c.Execution.SHA256() || a.GrantSHA256() != c.ExecutionGrantSHA256 || !a.Grant.Payload.ExpiresAt.Equal(c.ExecutionGrantExpiresAt) || time.Now().Before(a.Grant.Payload.ExpiresAt) {
		return ErrRecoveryRequired
	}
	prepared, err := readPersistentPrepared(workspace, id)
	if err != nil || prepared != c.Prepared {
		return ErrRecoveryRequired
	}
	if _, err = os.Lstat(filepath.Join(workspace, "persistent-ownership", id+".launched.json")); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	for _, name := range []string{id + ".transition-resumed.json", id + ".resume-exited.json"} {
		if err = j.lstat(name); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
