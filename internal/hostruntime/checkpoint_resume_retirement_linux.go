//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type checkpointResumeRetirementSession struct {
	journal                              *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	helperPath                           string
	current                              *currentRetirementProof
	mu                                   sync.Mutex
	closed                               bool
	preparation                          CheckpointResumeRetirementPreparation
	command                              CheckpointResumeRetirementCommand
	manager                              *PersistentManager
	prepared                             *checkpoint.PreparedUnlaunchedRetirement
	store                                *checkpoint.Store
	tree                                 *resumeRetirementTree
	binary                               *resumeRetirementTree
	root, sourceParent, quarantineParent int
	sourceName                           string
	plan                                 resumeRetirementPlan
	existing                             *CheckpointResumeRetirementResult
	cancel                               context.CancelFunc
	done                                 func()
}

func (s *checkpointResumeRetirementSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.journal.Close()
	if s.current != nil {
		s.current.Close()
	}
	s.cancel()
	if s.prepared != nil {
		s.prepared.Close()
	}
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
func retirementAbsent(workspace, id string) error {
	probe, e := openFamilyProbe(workspace)
	if e != nil {
		return e
	}
	defer probe.Close()
	for _, family := range []struct {
		dir    string
		suffix []string
	}{
		{"persistent-ownership", []string{".prepared.json", ".launched.json", createKernelIntentSuffix}},
		{"persistent", []string{".intent.json", ".started.json", ".stop-intent.json", ".stopped.json"}},
		{"persistent-shutdown", []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"}},
		{"persistent-checkpoints", []string{".resumed.json", ".resume-exited.json", ".resume-recovery.json", ".abort-intent.json"}},
	} {
		// SEC-90 slice 3: each family is opened below the pinned workspace,
		// checked on its descriptor, and listed and probed below it.
		parent, e := probe.open(family.dir)
		if e != nil {
			return e
		}
		if parent == nil {
			continue
		}
		names, e := listJournalAt(parent, 8193)
		if e != nil || len(names) > 8192 {
			parent.Close()
			return ErrRecoveryRequired
		}
		for _, name := range names {
			if strings.HasPrefix(name, id+".") {
				allowed := family.dir == "persistent-checkpoints" && (name == id+".resume-intent.json" || name == id+".resume-retirement-intent.json" || name == id+".resume-retired.json")
				if !allowed {
					parent.Close()
					return ErrRecoveryRequired
				}
			}
		}
		for _, suffix := range family.suffix {
			if _, e := lstatJournalAt(parent, id+suffix); !os.IsNotExist(e) {
				parent.Close()
				return ErrRecoveryRequired
			}
		}
		parent.Close()
	}
	if !probe.absent("checkpoint-deletions") {
		return ErrRecoveryRequired
	}
	return persistentDeleteResourcesAbsent(id)
}
func auditedRetirementHelper(p CheckpointResumeRetirementPolicy) bool {
	return p.Version == 1 && p.Valid() && p.HistoricalHelperSHA256 == "47d2fd3c95168eddf7cee1f0777efc381813ed114ca471859254efafce82fe29"
}
func (f *PersistentFleet) PrepareCheckpointResumeRetirement(ctx context.Context, q CheckpointResumeRetirementPreparationRequest) (CheckpointResumeRetirementPreparation, error) {
	return f.prepareCheckpointResumeRetirement(ctx, q, auditedRetirementHelper, CurrentCheckpointCompatibility)
}
func (f *PersistentFleet) prepareCheckpointResumeRetirement(ctx context.Context, q CheckpointResumeRetirementPreparationRequest, audit func(CheckpointResumeRetirementPolicy) bool, observe func(context.Context, Profile) (checkpoint.Compatibility, error), currentAuthorities ...*currentRetirementAuthority) (CheckpointResumeRetirementPreparation, error) {
	return f.prepareCheckpointResumeRetirementHooked(ctx, q, audit, observe, nil, currentAuthorities...)
}

// prepareCheckpointResumeRetirementHooked is the preparation with an optional
// crash-injection hook around the durable refusal (CKP-103).
//
// A typed mismatch (policy, ownership, session or unknown provenance)
// is decided under the manager and checkpoint abort locks. When no
// retirement history of the attempt exists, it becomes a durable refusal
// returned as *CheckpointResumeRetirementRefusedError; otherwise the original
// error is returned and the completion path stays the only exit. A command
// that already has a durable refusal is refused again with the same receipt
// and the helper-set replay marker, before any other check.
func (f *PersistentFleet) prepareCheckpointResumeRetirementHooked(ctx context.Context, q CheckpointResumeRetirementPreparationRequest, audit func(CheckpointResumeRetirementPolicy) bool, observe func(context.Context, Profile) (checkpoint.Compatibility, error), hook func(string) error, currentAuthorities ...*currentRetirementAuthority) (out CheckpointResumeRetirementPreparation, failure error) {
	stage := "policy"
	defer func() {
		if failure != nil {
			failure = fmt.Errorf("checkpoint retirement preparation %s: %w", stage, failure)
		}
	}()
	var z CheckpointResumeRetirementPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	f.mu.Lock()
	policy := f.resumeRetirementPolicy
	f.mu.Unlock()
	if policy == nil || !audit(*policy) {
		return z, ErrRecoveryRequired
	}
	// A configured, audited policy that names other historical digests than
	// the immutable command can never accept it. It is refused under the
	// locks below, not here.
	policyMismatch := policy.HistoricalHelperSHA256 != q.Command.HistoricalHelperSHA256 || (policy.Version == 1 && policy.HistoricalProvenanceSHA256 != q.Command.HistoricalProvenanceSHA256)
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stopRequest := context.AfterFunc(ctx, cancel)
	defer stopRequest()
	stage = "fleet_activity"
	m, done, call, e := f.checkpointPrelaunchManager(work, q.Command.Resume)
	if e != nil {
		cancel()
		return z, e
	}
	m.mu.Lock()
	s := &checkpointResumeRetirementSession{manager: m, command: q.Command, helperPath: policy.HistoricalHelperPath, cancel: cancel, root: -1, sourceParent: -1, quarantineParent: -1, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
	failed := true
	defer func() {
		if failed {
			s.closeLocked()
		}
	}()
	if e = m.checkpointAbortLock(call); e != nil {
		return z, e
	}
	stage = "refusal"
	if prior, e := readRetirementRefusal(m.p.Workspace, q.Command); e != nil {
		return z, e
	} else if prior != nil {
		return z, &CheckpointResumeRetirementRefusedError{Refusal: replayedReceipt(*prior)}
	}
	if policyMismatch {
		return z, refuseResumeRetirementLocked(call, m.p.Workspace, q, ResumeRetirementRefusedPolicy, ErrRecoveryRequired, hook)
	}
	stage = "fleet_activity"
	// The suspending helper keeps the source session whose exit Suspend proved;
	// only that exact session is not fleet activity for this checkpoint.
	if m.session != nil && !m.retainedExitedSourceLocked(q.Command.Resume.Manifest, q.Command.Resume.ManifestSHA256) {
		return z, refuseResumeRetirementLocked(call, m.p.Workspace, q, ResumeRetirementRefusedSession, ErrRecoveryRequired, hook)
	}
	stage = "absence"
	if e = retirementAbsent(m.p.Workspace, q.Command.Resume.Identity.OperationID); e != nil {
		return z, e
	}
	stage = "network_absence"
	if e = retirementNetworkAbsent(call, m.p, q.Command.Resume); e != nil {
		return z, e
	}
	stage = "compatibility"
	current, e := observe(call, m.p)
	if e != nil || current != q.Command.Resume.CurrentCompatibility {
		return z, ErrRecoveryRequired
	}
	// The scoped administrative attestation is independent of this binary check.
	// This verifies retained bytes, not an invented historical executed-inode claim.
	if e = trusted(filepath.Dir(policy.HistoricalHelperPath), true); e != nil {
		return z, e
	}
	stage = "historical_helper"
	parent, e := unix.Open(filepath.Dir(policy.HistoricalHelperPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return z, e
	}
	s.binary, e = retirementTree(call, parent, filepath.Base(policy.HistoricalHelperPath), 0)
	unix.Close(parent)
	if e != nil {
		return z, e
	}
	if len(s.binary.objects) != 1 || s.binary.objects[0].object.Mode&0022 != 0 || s.binary.objects[0].object.SHA256 != policy.HistoricalHelperSHA256 {
		return z, ErrRecoveryRequired
	}
	if e = trusted(m.p.Workspace, true); e != nil {
		return z, e
	}
	stage = "workspace"
	s.root, e = unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return z, e
	}
	// SEC-90 slice 3: the session's persistent-checkpoints records are read
	// and written below this journal, opened once below the pinned
	// workspace.
	s.journal, e = openCheckpointJournalIn(s.root, m.p.Workspace)
	if e != nil {
		return z, e
	}
	if policy.Version == 2 {
		if len(currentAuthorities) != 1 || currentAuthorities[0] == nil {
			return z, ErrRecoveryRequired
		}
		s.current, e = f.prepareCurrentRetirementProof(call, s, *policy, currentAuthorities[0])
		if e == errRetirementDigestAbsent {
			return z, refuseResumeRetirementLocked(call, m.p.Workspace, q, ResumeRetirementRefusedProvenance, ErrNotFound, hook)
		}
		if e != nil {
			return z, e
		}
	}
	s.sourceParent, e = deleteOpen(s.root, "persistent-disks")
	if e != nil && e != unix.ENOENT {
		return z, e
	}
	id := q.Command.Resume.Identity.OperationID
	raw, readErr := readResumeRetirementPlan(m.p.Workspace, id, &stage)
	if readErr == nil {
		if decode(raw, &s.plan) != nil || s.plan.Version != 1 || s.plan.Command.SHA256() != q.Command.SHA256() {
			return z, ErrProfileConflict
		}
	} else if !os.IsNotExist(readErr) {
		return z, readErr
	}
	stage = "quarantine_inventory"
	quarantine := filepath.Join(m.p.Workspace, "checkpoint-resume-quarantine")
	s.quarantineParent, e = deleteOpen(s.root, "checkpoint-resume-quarantine")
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
		s.sourceName = ""
		s.tree = &resumeRetirementTree{root: -1}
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
	objects := s.tree.Inventory()
	if readErr == nil {
		if !sameRetirementObjects(s.plan.Objects, objects, s.sourceName == "") {
			return z, ErrRecoveryRequired
		}
	} else {
		s.plan = resumeRetirementPlan{Version: 1, Command: q.Command, Objects: objects, RetainedDiskMiB: (s.tree.bytes + (1 << 20) - 1) >> 20}
	}
	if !checkpointPrelaunchBounded(s.plan) || s.plan.RetainedDiskMiB < 0 || s.plan.RetainedDiskMiB > q.Command.Resume.Manifest.Resources.MemoryMiB+q.Command.Resume.Manifest.Resources.DiskMiB+64 {
		return z, ErrRecoveryRequired
	}
	stage = "prior_receipt"
	receiptRaw, re := s.journal.read(id+".resume-retired.json", true)
	if re == nil {
		var r CheckpointResumeRetirementResult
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
	stage = "artifact_prepare"
	s.prepared, e = s.store.PrepareUnlaunchedRetirement(call, q.Command.Resume.Manifest, q.Command.ExpectedOwnership)
	if errors.Is(e, checkpoint.ErrOwnershipMismatch) {
		return z, refuseResumeRetirementLocked(call, m.p.Workspace, q, ResumeRetirementRefusedOwnership, e, hook)
	}
	if e != nil {
		return z, e
	}
	if e = call.Err(); e != nil {
		return z, e
	}
	stage = "session"
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return z, e
	}
	z = CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(s.plan), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if s.existing != nil {
		z.ExistingResultSHA256 = s.existing.SHA256()
	}
	if !z.ValidFor(q.Command) {
		return CheckpointResumeRetirementPreparation{}, ErrRecoveryRequired
	}
	s.preparation = z
	f.mu.Lock()
	if f.resumeRetirementSessions == nil {
		f.resumeRetirementSessions = map[string]*checkpointResumeRetirementSession{}
	}
	f.resumeRetirementSessions[z.SessionID] = s
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.resumeRetirementSessions, z.SessionID)
		f.mu.Unlock()
	}()
	return z, nil
}
func sameRetirementObjects(expected, actual []resumeRetirementObject, renamed bool) bool {
	if len(expected) != len(actual) {
		return false
	}
	for i, a := range actual {
		e := expected[i]
		if renamed && e.Name == "." {
			a.CtimeNS = e.CtimeNS
		}
		if a != e {
			return false
		}
	}
	return true
}
func (f *PersistentFleet) RetireCheckpointResume(ctx context.Context, e CheckpointResumeRetirementExecution) (CheckpointResumeRetirementResult, error) {
	return f.retireCheckpointResume(ctx, e, nil)
}
func (f *PersistentFleet) retireCheckpointResume(ctx context.Context, e CheckpointResumeRetirementExecution, hook func(string) error) (CheckpointResumeRetirementResult, error) {
	var z CheckpointResumeRetirementResult
	if !e.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	s := f.resumeRetirementSessions[e.Preparation.SessionID]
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
	if s.current != nil {
		if err := s.current.Revalidate(ctx, s); err != nil {
			return z, err
		}
	}
	if err := s.revalidateNames(); err != nil {
		return z, err
	}
	if len(s.tree.objects) == 0 {
		var st unix.Stat_t
		for _, parent := range []int{s.sourceParent, s.quarantineParent} {
			if parent >= 0 && unix.Fstatat(parent, e.Command.Resume.Identity.OperationID, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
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
	if err := retirementNetworkAbsent(ctx, s.manager.p, e.Command.Resume); err != nil {
		return z, err
	}
	if err := retirementAbsent(s.manager.p.Workspace, e.Command.Resume.Identity.OperationID); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	// CKP-103: a refused command is never executed, whatever session exists;
	// checked before the retained source session is dropped.
	if prior, err := readRetirementRefusal(s.manager.p.Workspace, e.Command); err != nil || prior != nil {
		return z, ErrRecoveryRequired
	}
	// As checkpoint cleanup does, drop the retained exited source session before
	// the first durable write. The manager lock has been held since preparation.
	if err := s.manager.releaseRetainedExitedSourceLocked(e.Command.Resume.Manifest, e.Command.Resume.ManifestSHA256); err != nil {
		return z, err
	}
	id := e.Command.Resume.Identity.OperationID
	for _, name := range []string{"checkpoint-resume-retirements", "checkpoint-resume-quarantine"} {
		fd, err := retirementEnsureDirectory(s.root, name)
		if err != nil {
			return z, err
		}
		unix.Close(fd)
	}
	if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".resume-retirement-intent.json", e.Command); err != nil {
		return z, err
	}
	if hook != nil {
		if err := hook("fence_published"); err != nil {
			return z, err
		}
	}
	if s.quarantineParent < 0 {
		var err error
		s.quarantineParent, err = deleteOpen(s.root, "checkpoint-resume-quarantine")
		if err != nil {
			return z, err
		}
	}
	if err := retirementWriteExact(s.root, "checkpoint-resume-retirements", id+".json", s.plan); err != nil {
		return z, err
	}
	if hook != nil {
		if err := hook("plan_published"); err != nil {
			return z, err
		}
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
	if err := retirementAbsent(s.manager.p.Workspace, e.Command.Resume.Identity.OperationID); err != nil {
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
			return CheckpointResumeRetirementResult{}, err
		}
		z = CheckpointResumeRetirementResult{Version: 1, Command: e.Command, FenceSHA256: e.Command.FenceSHA256(), Preparation: e.Preparation, QuarantineSHA256: snapshotHash(s.plan), RetainedDiskMiB: s.plan.RetainedDiskMiB, CompletedAt: completed}
		if !z.ValidFor(e.Command) {
			return CheckpointResumeRetirementResult{}, ErrRecoveryRequired
		}
		if hook != nil {
			if err := hook("completion_stamped"); err != nil {
				return CheckpointResumeRetirementResult{}, err
			}
		}
		if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".resume-retired.json", z); err != nil {
			return CheckpointResumeRetirementResult{}, err
		}
	}
	if hook != nil {
		if err := hook("receipt_published"); err != nil {
			return CheckpointResumeRetirementResult{}, err
		}
	}
	commit, cancel := afterReceiptContext(ctx)
	defer cancel()
	if _, err := s.prepared.Commit(commit, z.StoreRetirement()); err != nil {
		return CheckpointResumeRetirementResult{}, err
	}
	if hook != nil {
		if err := hook("ownership_committed"); err != nil {
			return CheckpointResumeRetirementResult{}, err
		}
	}
	return z, nil
}
func retirementWriteExact(root int, dir, name string, v any) error {
	return retirementWriteExactFrom(root, dir, name, v, "checkpoint-resume-retirements")
}
func retirementWriteExactFrom(root int, dir, name string, v any, staging string) error {
	dst, e := deleteOpen(root, dir)
	if e != nil {
		return e
	}
	defer unix.Close(dst)
	return retirementWriteExactAtFrom(root, dst, name, v, staging)
}

// retirementWriteExactAt is retirementWriteExact into the journal directory
// dst the caller holds (SEC-90 slice 3: a session writes its
// persistent-checkpoints records below the journal descriptor it read its
// projection from, not below a journal re-opened by name).
func retirementWriteExactAt(root, dst int, name string, v any) error {
	return retirementWriteExactAtFrom(root, dst, name, v, "checkpoint-resume-retirements")
}

// retirementWriteExactAtFrom is retirementWriteExactFrom into the held
// directory dst; an absent journal (dst < 0) is ENOENT, as its open was.
func retirementWriteExactAtFrom(root, dst int, name string, v any, staging string) error {
	if dst < 0 {
		return unix.ENOENT
	}
	fd, e := unix.Openat(dst, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e == nil {
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size > CheckpointPrelaunchMaxBytes {
			return ErrRecoveryRequired
		}
		raw, err := io.ReadAll(io.LimitReader(f, CheckpointPrelaunchMaxBytes+1))
		if err != nil {
			return err
		}
		expected, err := json.Marshal(v)
		var compact bytes.Buffer
		if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), expected) {
			return ErrRecoveryRequired
		}
		// Replay: the bytes were fsynced before the no-replace rename, but the
		// rename itself is durable only after dst is fsynced. A writer that
		// died, or whose dst fsync failed, left a name that a power cut may
		// remove; callers go on to quarantine, unlink payload or report
		// success on the strength of this record.
		return durableSyncDir(dst, "replay:"+name)
	}
	if e != unix.ENOENT {
		return e
	}
	return retirementAtomicPublishFrom(root, dst, staging, name, v)
}
func retirementEnsureDirectory(root int, name string) (int, error) {
	if name != "ordinary-resume-disposals" && name != "ordinary-resume-quarantine" && name != "ordinary-resume-recovery" && name != "checkpoint-resume-retirements" && name != "checkpoint-resume-quarantine" && name != "checkpoint-resume-disposals" && name != resumeRetirementRefusalFamily {
		return -1, ErrInvalid
	}
	if e := durableNamespace("mkdir", "ensure:"+name, func() error { return unix.Mkdirat(root, name, 0700) }); e != nil && e != unix.EEXIST {
		return -1, e
	}
	fd, e := deleteOpen(root, name)
	if e != nil {
		return -1, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != 0 {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	if e = durableSyncDir(root, "ensure:"+name); e != nil {
		unix.Close(fd)
		return -1, e
	}
	return fd, nil
}
func (f *PersistentFleet) LookupCheckpointResumeRetirement(ctx context.Context, c CheckpointResumeRetirementCommand) (CheckpointResumeRetirementResult, bool, error) {
	var z CheckpointResumeRetirementResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, call, e := f.checkpointPrelaunchManager(ctx, c.Resume)
	if e != nil {
		return z, false, e
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, e = persistentProfileLock(m.p)
		if e != nil {
			return z, false, e
		}
	}
	g, e := readCheckpointProjection(call, m.p)
	if e != nil {
		return z, false, e
	}
	r, ok := g.resumeRetired[c.Resume.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	o := g.owners[c.Resume.Manifest.Source.SuspendOperationID]
	for _, prior := range o.RetiredAttempts {
		if prior == r.StoreRetirement() {
			return r, true, nil
		}
	}
	return z, false, nil // receipt exists but ownership repair must finish first
}

func (s *checkpointResumeRetirementSession) revalidateNames() error {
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
	}{{"persistent-disks", s.sourceParent}, {"checkpoint-resume-quarantine", s.quarantineParent}} {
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
		if parent < 0 || unix.Fstatat(parent, s.command.Resume.Identity.OperationID, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(s.tree.root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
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

// Unpublished staging contains only command/proof metadata and is not authority.
// Under the exclusive workspace lock, an interrupted staging write can be
// rewritten; only a synced no-replace publication becomes durable authority.
func retirementAtomicPublish(root, dst int, name string, v any) error {
	return retirementAtomicPublishFrom(root, dst, "checkpoint-resume-retirements", name, v)
}
func retirementAtomicPublishFrom(root, dst int, staging, name string, v any) error {
	if staging != "ordinary-resume-disposals" && staging != "checkpoint-resume-retirements" && staging != "ordinary-resume-recovery" && staging != resumeRetirementRefusalFamily {
		return ErrInvalid
	}
	if filepath.Base(name) != name {
		return ErrInvalid
	}
	src, e := deleteOpen(root, staging)
	if e != nil {
		return e
	}
	defer unix.Close(src)
	temp := ".publish-" + name + ".tmp"
	fd := -1
	e = durableNamespace("create", "staging:"+name, func() error {
		var err error
		fd, err = unix.Openat(src, temp, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
		return err
	})
	if e != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return e
	}
	f := os.NewFile(uintptr(fd), temp)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 {
		return ErrRecoveryRequired
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	// A staging file left by a failed attempt is truncated and rewritten, so
	// its fsync covers freshly dirtied pages; a failed data fsync is never
	// retried on the same pages.
	if e = durableTruncate(f, 0, "staging:"+name); e != nil {
		return e
	}
	if _, e = durableWriteAt(f, raw, 0, "staging:"+name); e != nil {
		return e
	}
	if e = durableSyncFile(f, "staging:"+name); e != nil {
		return e
	}
	if e = durableSyncDir(src, "staging-dir:"+name); e != nil {
		return e
	}
	if e = durableNamespace("rename", "publish:"+name, func() error { return unix.Renameat2(src, temp, dst, name, unix.RENAME_NOREPLACE) }); e != nil {
		return e
	}
	if e = durableSyncDir(dst, "publish:"+name); e != nil {
		return e
	}
	return durableSyncDir(src, "staging-dir:"+name)
}

func retirementNetworkAbsent(ctx context.Context, p Profile, c ResumeCommand) error {
	if c.Manifest.Source.NetworkMode == "isolated_no_nic" {
		return nil
	}
	if p.networkWorkspace == "" {
		return ErrRecoveryRequired
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	entries, e := readPool(p.networkWorkspace)
	if e != nil {
		return e
	}
	if entry, ok := entries[c.Identity.OperationID]; ok && !entry.Released {
		return ErrRecoveryRequired
	}
	network, e := NewPersistentNetwork(p.networkWorkspace, c.Identity.OperationID, "ac-persistent-"+c.Identity.OperationID)
	if e != nil {
		return e
	}
	return network.VerifyGone(ctx)
}

// readResumeRetirementPlan reads a prior resume retirement plan: the plan
// directory, when present, must be a trusted namespace, and the plan is a
// private journal record. stage names the step for the caller's refusal.
//
// The directory is opened by descriptor beneath the pinned workspace and
// checked again on it, and the plan is read and made durable relative to it
// (SEC-86): an exchange of the workspace or the directory after the check
// cannot redirect the read.
func readResumeRetirementPlan(workspace, id string, stage *string) ([]byte, error) {
	planDir := filepath.Join(workspace, "checkpoint-resume-retirements")
	if _, err := os.Lstat(planDir); err == nil {
		if err = trusted(planDir, true); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	*stage = "prior_plan"
	root, err := openJournalRoot(workspace)
	if journalLinkRefused(err) {
		return nil, errUntrustedNamespace
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := openJournalBeneath(root, "checkpoint-resume-retirements")
	if journalLinkRefused(err) {
		return nil, errUntrustedNamespace
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	for _, f := range []*os.File{root, dir} {
		if st, err := journalStat(f); err != nil {
			return nil, err
		} else if !journalTrustedDirectory(st) {
			return nil, errUntrustedNamespace
		}
	}
	raw, err := readJournalAt(dir, id+".json", true)
	if err != nil {
		return nil, err
	}
	if err = syncJournalDir(dir); err != nil {
		return nil, err
	}
	return raw, nil
}
