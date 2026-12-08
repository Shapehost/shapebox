//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type checkpointTransitionNeverSession struct {
	journal                              *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	publicKey                            string
	helperPath                           string
	mu                                   sync.Mutex
	closed                               bool
	preparation                          TransitionTerminalPreparation
	command                              TransitionTerminalCommand
	manager                              *PersistentManager
	store                                *checkpoint.Store
	tree                                 *resumeRetirementTree
	binary                               *resumeRetirementTree
	root, sourceParent, quarantineParent int
	sourceName                           string
	plan                                 transitionNeverPlan
	existing                             *TransitionTerminalResult
	// unspawned is the hash of an unspawned launch (CKP-108) this preparation
	// inspected; execution settles it before its fence.
	unspawned string
	cancel    context.CancelFunc
	context   context.Context
	done      func()
}

func (s *checkpointTransitionNeverSession) closeLocked() {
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
func transitionNeverAbsent(workspace, id string) error {
	return transitionNeverAbsentAllowing(workspace, id, false)
}

// transitionNeverAbsentAllowing is transitionNeverAbsent; with unspawned it
// also accepts the records of an unspawned launch (CKP-108), the unspawned and
// prepared records, whose remaining runtime resources the caller inspected
// instead of requiring them absent.
func transitionNeverAbsentAllowing(workspace, id string, unspawned bool) error {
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
		{"persistent-checkpoints", []string{".resumed.json", ".transition-resumed.json", ".resume-exited.json", ".resume-recovery.json", ".abort-intent.json"}},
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
				allowed := family.dir == "persistent-checkpoints" && (name == id+".transition-resume-intent.json" || name == id+".transition-execution.json" || name == id+".transition-terminal-intent.json" || name == id+".transition-terminal.json") || unspawned && family.dir == "persistent-ownership" && (name == id+unspawnedSuffix || name == id+".prepared.json")
				if !allowed {
					parent.Close()
					return ErrRecoveryRequired
				}
			}
		}
		for _, suffix := range family.suffix {
			if unspawned && family.dir == "persistent-ownership" && suffix == ".prepared.json" {
				continue
			}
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
	if unspawned {
		return nil
	}
	return persistentDeleteResourcesAbsent(id)
}
func (f *PersistentFleet) prepareTransitionNeverTerminal(ctx context.Context, q TransitionTerminalPreparationRequest, audit func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error), observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (out TransitionTerminalPreparation, failure error) {
	return f.prepareTransitionNeverTerminalAuthority(ctx, q, audit, observe, "")
}
func (f *PersistentFleet) prepareTransitionNeverTerminalAuthority(ctx context.Context, q TransitionTerminalPreparationRequest, audit func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error), observe func(context.Context, Profile) (checkpoint.Compatibility, error), publicKey string) (out TransitionTerminalPreparation, failure error) {
	stage := "policy"
	defer func() {
		if failure != nil {
			failure = fmt.Errorf("checkpoint retirement preparation %s: %w", stage, failure)
		}
	}()
	var z TransitionTerminalPreparation
	if !q.ValidAt(time.Now().UTC()) || q.Command.Kind != "never_launched" {
		return z, ErrInvalid
	}
	executor, e := audit(ctx, q.Command.Resume)
	helperPath := executor.Path
	if e != nil {
		return z, e
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stopRequest := context.AfterFunc(ctx, cancel)
	defer stopRequest()
	stage = "fleet_activity"
	m, done, call, e := f.transitionTerminalManagerForRepair(work, q.Command.Resume, q.Command.RepairAuthorization != nil)
	if e != nil {
		cancel()
		return z, e
	}
	m.mu.Lock()
	s := &checkpointTransitionNeverSession{publicKey: publicKey, manager: m, command: q.Command, helperPath: helperPath, cancel: cancel, context: work, root: -1, sourceParent: -1, quarantineParent: -1, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
	failed := true
	defer func() {
		if failed {
			s.closeLocked()
		}
	}()
	if e = m.checkpointAbortLock(call); e != nil {
		return z, e
	}
	if m.session != nil && !m.retainedExitedSourceLocked(q.Command.Resume.Manifest, q.Command.Resume.ManifestSHA256) {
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
	if err != nil {
		return z, err
	}
	if q.Command.RepairAuthorization != nil {
		if err = verifyTransitionRepairAuthorityIn(call, s.journal, m.p, q.Command, publicKey); err != nil {
			return z, err
		}
		if q.Command.NoDelivery {
			authErr := s.journal.lstat(q.Command.Resume.Identity.OperationID + ".transition-execution.json")
			if os.IsNotExist(authErr) {
				f.mu.Lock()
				entries, entryErr := f.entries()
				_, exists := entries[q.Command.Resume.Identity.OperationID]
				if entryErr == nil && !exists {
					// R3: a retired route is never "never routed".
					entryErr = f.refuseRetiredRouteReuse(entries, q.Command.Resume.Identity.OperationID)
				}
				f.mu.Unlock()
				if entryErr != nil || exists {
					return z, ErrRecoveryRequired
				}
			}
		}
	} else if graph.transitionResumes[q.Command.Resume.Identity.OperationID].SHA256() != q.Command.Resume.SHA256() {
		return z, ErrRecoveryRequired
	}
	stage = "absence"
	if e = transitionNeverLeftovers(call, m.p, q.Command.Resume, &s.unspawned); e != nil {
		return z, e
	}
	stage = "compatibility"
	current, e := observe(call, m.p)
	if e != nil || current != q.Command.Resume.CurrentCompatibility {
		return z, ErrRecoveryRequired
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
	if len(s.binary.objects) != 1 || s.binary.objects[0].object.Device != executor.Object.Device || s.binary.objects[0].object.Inode != executor.Object.Inode || s.binary.objects[0].object.Mode&0022 != 0 || s.binary.objects[0].object.SHA256 != q.Command.Resume.Evidence.Target.Root.HelperSHA256 {
		return z, ErrRecoveryRequired
	}
	stage = "workspace"
	s.sourceParent, e = deleteOpen(s.root, "persistent-disks")
	if e != nil && e != unix.ENOENT {
		return z, e
	}
	id := q.Command.Resume.Identity.OperationID
	planDir := filepath.Join(m.p.Workspace, "checkpoint-transition-retirements")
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
	quarantine := filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine")
	s.quarantineParent, e = deleteOpen(s.root, "checkpoint-transition-quarantine")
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
		s.plan = transitionNeverPlan{Version: 1, Command: q.Command, Objects: objects, RetainedDiskMiB: (s.tree.bytes + (1 << 20) - 1) >> 20}
	}
	if !checkpointPrelaunchBounded(s.plan) || s.plan.RetainedDiskMiB < 0 || s.plan.RetainedDiskMiB > q.Command.Resume.Manifest.Resources.MemoryMiB+q.Command.Resume.Manifest.Resources.DiskMiB+64 {
		return z, ErrRecoveryRequired
	}
	stage = "prior_receipt"
	receiptRaw, re := s.journal.read(id+".transition-terminal.json", true)
	if re == nil {
		var r TransitionTerminalResult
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
	owner, found, e := s.store.LookupTransitionOwnership(call, q.Command.Resume.Manifest.CheckpointID, q.Command.Resume.ManifestSHA256)
	if e != nil {
		return z, e
	}
	if !found && q.Command.RepairAuthorization != nil {
		prior, err := s.store.Ownership(call, q.Command.Resume.Manifest.CheckpointID, q.Command.Resume.ManifestSHA256)
		if err != nil || checkpoint.OwnershipSHA256(prior) != checkpoint.OwnershipSHA256(q.Command.Resume.PriorOwnership) {
			return z, ErrRecoveryRequired
		}
	} else if !found || owner.ClaimSHA256() != q.Command.ExpectedOwnership.ClaimSHA256() {
		return z, ErrRecoveryRequired
	}
	if found && s.existing == nil && owner.SHA256() != q.Command.ExpectedOwnership.SHA256() {
		return z, ErrRecoveryRequired
	}
	if s.existing != nil && owner.SHA256() != q.Command.ExpectedOwnership.SHA256() && (owner.UnlaunchedRetirement == nil || *owner.UnlaunchedRetirement != s.existing.StoreRetirement()) {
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
	z = TransitionTerminalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(s.plan), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if s.existing != nil {
		z.ExistingResultSHA256 = s.existing.SHA256()
	}
	if !z.ValidFor(q.Command) {
		return TransitionTerminalPreparation{}, ErrRecoveryRequired
	}
	s.preparation = z
	f.mu.Lock()
	if f.transitionNeverSessions == nil {
		f.transitionNeverSessions = map[string]*checkpointTransitionNeverSession{}
	}
	f.transitionNeverSessions[z.SessionID] = s
	f.mu.Unlock()
	failed = false
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.transitionNeverSessions, z.SessionID)
		f.mu.Unlock()
	}()
	return z, nil
}
func (f *PersistentFleet) executeTransitionNeverTerminal(ctx context.Context, e TransitionTerminalExecution, hook func(string) error) (TransitionTerminalResult, error) {
	var z TransitionTerminalResult
	if !e.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	s := f.transitionNeverSessions[e.Preparation.SessionID]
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
	if e.Command.RepairAuthorization != nil {
		if err := verifyTransitionRepairAuthorityIn(ctx, s.journal, s.manager.p, e.Command, s.publicKey); err != nil {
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
	if s.unspawned != "" {
		// CKP-108: drain the unspawned launch this preparation inspected.
		if _, err := settleUnspawned(ctx, s.manager.p, e.Command.Resume.Identity.OperationID, s.unspawned); err != nil {
			return z, err
		}
		if hook != nil {
			if err := hook("unspawned_settled"); err != nil {
				return z, err
			}
		}
	}
	if err := transitionNeverNetworkAbsent(ctx, s.manager.p, e.Command.Resume); err != nil {
		return z, err
	}
	if err := transitionNeverAbsent(s.manager.p.Workspace, e.Command.Resume.Identity.OperationID); err != nil {
		return z, err
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if err := s.manager.releaseRetainedExitedSourceLocked(e.Command.Resume.Manifest, e.Command.Resume.ManifestSHA256); err != nil {
		return z, err
	}
	id := e.Command.Resume.Identity.OperationID
	for _, name := range []string{"checkpoint-transition-retirements", "checkpoint-transition-quarantine"} {
		fd, err := transitionEnsureDirectory(s.root, name)
		if err != nil {
			return z, err
		}
		unix.Close(fd)
	}
	if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".transition-terminal-intent.json", e.Command); err != nil {
		return z, err
	}
	if hook != nil {
		if err := hook("fence_published"); err != nil {
			return z, err
		}
	}
	if e.Command.RepairAuthorization != nil {
		if err := f.publishTransitionTerminalClaim(ctx, s, e.Command, hook); err != nil {
			return z, err
		}
	}
	if s.quarantineParent < 0 {
		var err error
		s.quarantineParent, err = deleteOpen(s.root, "checkpoint-transition-quarantine")
		if err != nil {
			return z, err
		}
	}
	if err := retirementWriteExact(s.root, "checkpoint-transition-retirements", id+".json", s.plan); err != nil {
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
	if err := transitionNeverAbsent(s.manager.p.Workspace, e.Command.Resume.Identity.OperationID); err != nil {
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
			return TransitionTerminalResult{}, err
		}
		z = TransitionTerminalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, QuarantineSHA256: snapshotHash(s.plan), RetainedDiskMiB: s.plan.RetainedDiskMiB, CompletedAt: completed}
		if !z.ValidFor(e.Command) {
			return TransitionTerminalResult{}, ErrRecoveryRequired
		}
		if hook != nil {
			if err := hook("completion_stamped"); err != nil {
				return TransitionTerminalResult{}, err
			}
		}
		if err := retirementWriteExactAt(s.root, s.journal.fd(), id+".transition-terminal.json", z); err != nil {
			return TransitionTerminalResult{}, err
		}
	}
	if hook != nil {
		if err := hook("receipt_published"); err != nil {
			return TransitionTerminalResult{}, err
		}
	}
	commit, cancel := afterReceiptContext(ctx)
	defer cancel()
	if _, err := s.store.RecordTransitionUnlaunchedRetirement(commit, e.Command.Resume.Manifest.CheckpointID, e.Command.Resume.ManifestSHA256, e.Command.Resume.ResumeIdentity(), z.StoreRetirement()); err != nil {
		return TransitionTerminalResult{}, err
	}
	if hook != nil {
		if err := hook("ownership_committed"); err != nil {
			return TransitionTerminalResult{}, err
		}
	}
	return z, nil
}
func (s *checkpointTransitionNeverSession) revalidateNames() error {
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
	}{{"persistent-disks", s.sourceParent}, {"checkpoint-transition-quarantine", s.quarantineParent}} {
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

// transitionNeverLeftovers is the never-launched absence proof. A launch whose
// unspawned record exists (CKP-108) may still hold its preparation: it is
// inspected read-only, and its hash is returned through unspawned for the
// execution that settles it. Otherwise every runtime object must be absent.
func transitionNeverLeftovers(ctx context.Context, p Profile, c TransitionResumeCommand, unspawned *string) error {
	hash, e := inspectUnspawned(ctx, p, c.Identity.OperationID)
	if e != nil {
		return e
	}
	if unspawned != nil {
		*unspawned = hash
	}
	if e = transitionNeverAbsentAllowing(p.Workspace, c.Identity.OperationID, hash != ""); e != nil {
		return e
	}
	if hash != "" {
		return nil
	}
	return transitionNeverNetworkAbsent(ctx, p, c)
}

// Unpublished staging contains only command/proof metadata and is not authority.
// Under the exclusive workspace lock, an interrupted staging write can be
// rewritten; only a synced no-replace publication becomes durable authority.
func transitionNeverNetworkAbsent(ctx context.Context, p Profile, c TransitionResumeCommand) error {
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

func transitionNeverExecutor(ctx context.Context, c TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
	var zero transitionNeverExecutorEvidence
	if !c.Valid() || ctx.Err() != nil {
		return zero, ErrInvalid
	}
	path, err := os.Executable()
	if err != nil {
		return zero, err
	}
	if err = trusted(filepath.Dir(path), true); err != nil {
		return zero, err
	}
	running, err := os.Open("/proc/self/exe")
	if err != nil {
		return zero, err
	}
	defer running.Close()
	var actual, named unix.Stat_t
	if unix.Fstat(int(running.Fd()), &actual) != nil || unix.Lstat(path, &named) != nil || actual.Dev != named.Dev || actual.Ino != named.Ino || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Uid != 0 || actual.Mode&0022 != 0 {
		return zero, ErrRecoveryRequired
	}
	return transitionNeverExecutorEvidence{Path: path, Object: ObjectIdentity{Device: uint64(actual.Dev), Inode: actual.Ino}}, nil
}

func transitionEnsureDirectory(root int, name string) (int, error) {
	if name != "checkpoint-transition-predecessor-disposals" && name != "checkpoint-transition-ambiguous-disposals" && name != "checkpoint-transition-ambiguous-retirements" && name != "checkpoint-transition-ambiguous-quarantine" && name != "checkpoint-transition-retirements" && name != "checkpoint-transition-quarantine" && name != "checkpoint-transition-disposals" {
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
