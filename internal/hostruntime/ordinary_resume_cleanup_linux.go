//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type ordinaryResumeCleanupSession struct {
	mu          sync.Mutex
	closed      bool
	command     OrdinaryResumeCleanupCommand
	preparation OrdinaryResumeCleanupPreparation
	manager     *PersistentManager
	root        int
	executor    *ordinaryDisposalExecutor
	plan        ordinaryCleanupPlan
	shards      []ordinaryCleanupShard
	chain       ordinaryCleanupChain
	prior       OrdinaryResumeCleanupProgress
	cancel      context.CancelFunc
	done        func()
}

func (s *ordinaryResumeCleanupSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	if s.executor != nil {
		s.executor.file.Close()
	}
	if s.root >= 0 {
		unix.Close(s.root)
	}
	s.manager.mu.Unlock()
	s.done()
}
func (f *PersistentFleet) PrepareOrdinaryResumeCleanup(ctx context.Context, q OrdinaryResumeCleanupPreparationRequest) (out OrdinaryResumeCleanupPreparation, err error) {
	if !q.ValidAt(time.Now().UTC()) {
		return out, ErrInvalid
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	m, done, call, err := f.checkpointPrelaunchManager(work, q.Command.Disposal.Command.Recovery.Command.Resume)
	if err != nil {
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &ordinaryResumeCleanupSession{command: q.Command, manager: m, root: -1, cancel: cancel, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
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
	s.chain, err = ordinaryCleanupAuthority(call, s.root, m, q.Command)
	if err != nil {
		return out, err
	}
	if err = ordinaryCleanupParentInventory(call, m.p.Workspace, q.Command, s.chain, false); err != nil {
		return out, err
	}
	s.prior, err = ordinaryCleanupProgressAt(s.root, q.Command)
	if err != nil || !ordinaryCleanupRepairMatches(s.prior, q) {
		return out, ErrRecoveryRequired
	}
	var completed OrdinaryResumeCleanupResult
	if err = ordinaryCleanupRead(s.root, q.Command.OperationID+".completed.json", &completed); !os.IsNotExist(err) {
		return out, ErrRecoveryRequired
	}
	executorCommand := q.Command.Disposal.Command
	executorCommand.HelperSHA256 = q.Command.HelperSHA256
	s.executor, err = pinOrdinaryDisposalExecutor(call, executorCommand)
	if err != nil {
		return out, err
	}
	if err = ordinaryCleanupAbsent(call, m.p, q.Command, s.chain); err != nil {
		return out, err
	}
	s.plan, s.shards, err = ordinaryCleanupLoadPlan(s.root, q.Command)
	replay := err == nil
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	if !replay {
		s.plan, s.shards, err = buildOrdinaryCleanupPlan(call, s.root, m.p, q.Command, s.chain)
		if err != nil {
			return out, err
		}
	}
	if err = ordinaryCleanupPlanChain(m.p.Workspace, q.Command, s.chain, s.plan); err != nil {
		return out, err
	}
	if err = ordinaryCleanupJournalInventory(s.root, q.Command, s.plan); err != nil && !os.IsNotExist(err) {
		return out, err
	}
	inventory, err := ordinaryCleanupRemaining(call, s.root, q.Command, s.shards, replay)
	if err != nil {
		return out, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	out = OrdinaryResumeCleanupPreparation{Version: 1, Repair: q.Repair, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), PlanSHA256: ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", s.plan), RemainingInventorySHA256: inventory, Executor: s.executor.observed, Amounts: s.plan.Amounts, PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if !out.ValidFor(q.Command) {
		return OrdinaryResumeCleanupPreparation{}, ErrRecoveryRequired
	}
	e := OrdinaryResumeCleanupExecution{Command: q.Command, Preparation: out}
	if !ordinaryCleanupBounded(ordinaryCleanupExecutionIntent{Version: 1, Execution: e}) || !ordinaryCleanupBounded(ordinaryCleanupResultFor(e, time.Date(2000, 1, 1, 0, 0, 0, 999999999, time.UTC))) {
		return OrdinaryResumeCleanupPreparation{}, ErrRecoveryRequired
	}
	s.preparation = out
	f.mu.Lock()
	if f.ordinaryCleanupSessions == nil {
		f.ordinaryCleanupSessions = map[string]*ordinaryResumeCleanupSession{}
	}
	f.ordinaryCleanupSessions[out.SessionID] = s
	f.mu.Unlock()
	keep = true
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.ordinaryCleanupSessions, out.SessionID)
		f.mu.Unlock()
	}()
	return out, nil
}
func (s *ordinaryResumeCleanupSession) revalidate(ctx context.Context) error {
	var held, named unix.Stat_t
	if unix.Fstat(s.root, &held) != nil || unix.Lstat(s.manager.p.Workspace, &named) != nil || held.Dev != named.Dev || held.Ino != named.Ino {
		return ErrRecoveryRequired
	}
	if err := s.executor.revalidate(ctx); err != nil {
		return err
	}
	return ordinaryCleanupAbsent(ctx, s.manager.p, s.command, s.chain)
}
func ordinaryCleanupResultFor(e OrdinaryResumeCleanupExecution, now time.Time) OrdinaryResumeCleanupResult {
	return OrdinaryResumeCleanupResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), PlanSHA256: e.Preparation.PlanSHA256, ChainSHA256: e.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: e.Preparation.Amounts, CompletedAt: now}
}
func (f *PersistentFleet) ExecuteOrdinaryResumeCleanup(ctx context.Context, e OrdinaryResumeCleanupExecution) (OrdinaryResumeCleanupResult, error) {
	return f.executeOrdinaryResumeCleanup(ctx, e, nil)
}
func (f *PersistentFleet) executeOrdinaryResumeCleanup(ctx context.Context, e OrdinaryResumeCleanupExecution, hook func(string) error) (out OrdinaryResumeCleanupResult, err error) {
	if !e.Valid() {
		return out, ErrInvalid
	}
	f.mu.Lock()
	s := f.ordinaryCleanupSessions[e.Preparation.SessionID]
	f.mu.Unlock()
	if s == nil {
		return out, ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.preparation != e.Preparation || s.command.SHA256() != e.Command.SHA256() {
		return out, ErrRecoveryRequired
	}
	defer s.closeLocked()
	if !time.Now().UTC().Before(e.Preparation.ExpiresAt) {
		return out, ErrRecoveryRequired
	}
	work, cancel := context.WithDeadline(ctx, e.Preparation.ExpiresAt)
	defer cancel()
	boundary := func(stage string) error {
		if err := work.Err(); err != nil {
			return err
		}
		if hook != nil {
			return hook(stage)
		}
		return nil
	}
	if err = s.revalidate(work); err != nil {
		return out, err
	}
	current, err := ordinaryCleanupProgressAt(s.root, e.Command)
	if err != nil || current != s.prior {
		return out, ErrRecoveryRequired
	}
	inventory, err := ordinaryCleanupRemaining(work, s.root, e.Command, s.shards, true)
	if err != nil || inventory != e.Preparation.RemainingInventorySHA256 {
		return out, ErrRecoveryRequired
	}
	record := ordinaryCleanupExecutionIntent{Version: 1, Execution: e, PriorExecutionAbsent: !e.Preparation.Repair.IsZero() && !s.prior.ExecutionPresent}
	if err = ordinaryCleanupWrite(s.root, ordinaryCleanupExecutionName(e.Command.OperationID, e.Preparation.Repair.Generation), record); err != nil {
		return out, err
	}
	if err = boundary("execution_intent_published"); err != nil {
		return out, err
	}
	for _, shard := range s.shards {
		if err = ordinaryCleanupWrite(s.root, ordinaryCleanupShardName(e.Command, shard.Kind, shard.ID), shard); err != nil {
			return out, err
		}
	}
	if err = ordinaryCleanupWrite(s.root, e.Command.OperationID+".plan.json", s.plan); err != nil {
		return out, err
	}
	if err = ordinaryCleanupJournalInventory(s.root, e.Command, s.plan); err != nil {
		return out, err
	}
	if err = boundary("plan_published"); err != nil {
		return out, err
	}
	store, err := checkpoint.Open(filepath.Join(s.manager.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return out, err
	}
	defer store.Close()
	for _, suspended := range s.chain.Suspended {
		id, pin := suspended.Manifest.CheckpointID, suspended.Manifest.SHA256()
		if _, done := s.chain.Collected[id]; done {
			continue
		}
		if err = s.revalidate(work); err != nil {
			return out, err
		}
		if id == e.Command.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID {
			recovery := e.Command.Disposal.Command.Recovery
			authority := checkpoint.OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: e.Command.OperationID, OwnershipSHA256: checkpoint.OwnershipSHA256(recovery.Command.ExpectedOwnership), RecoverySHA256: recovery.SHA256(), DisposalSHA256: e.Command.Disposal.SHA256(), TerminalAt: e.Command.Disposal.CompletedAt}
			_, err = store.CollectOrdinaryTerminal(work, id, pin, authority)
		} else {
			// The accepted predecessor's authentic successor exit was already verified
			// by the chain. Its ordinary owner has a real recorded resume exit.
			if _, err = store.Retire(work, id, pin); err == nil {
				_, err = store.Collect(work, id, pin)
			} else {
				_, owner, readErr := store.ReadOwnershipMetadata(work, id, pin)
				if readErr == nil && owner.Phase == "retired" {
					_, err = store.Collect(work, id, pin)
				}
			}
		}
		if err != nil {
			return out, err
		}
		if err = boundary("checkpoint_collected_" + id); err != nil {
			return out, err
		}
	}
	for _, kind := range []string{"capture", "source", "original"} {
		for _, shard := range s.shards {
			if shard.Kind != kind {
				continue
			}
			if err = s.revalidate(work); err != nil {
				return out, err
			}
			if err = ordinaryCleanupRemoveTree(work, s.root, e.Command, shard, boundary); err != nil {
				return out, err
			}
			if err = boundary("tree_removed_" + kind + "_" + shard.ID); err != nil {
				return out, err
			}
		}
	}
	if err = ordinaryCleanupParentInventory(work, s.manager.p.Workspace, e.Command, s.chain, true); err != nil {
		return out, err
	}
	if err = verifyOrdinaryCleanupCollections(work, s.manager.p, e.Command, s.chain); err != nil {
		return out, err
	}
	if err = verifyOrdinaryCleanupAbsent(work, s.root, e.Command, s.plan, s.shards); err != nil {
		return out, err
	}
	if err = s.revalidate(work); err != nil {
		return out, err
	}
	if err = boundary("before_completion_time"); err != nil {
		return out, err
	}
	completed := time.Now().UTC()
	if deadline, ok := work.Deadline(); !ok || !completed.Before(deadline) {
		return OrdinaryResumeCleanupResult{}, ErrRecoveryRequired
	}
	if err = work.Err(); err != nil {
		return OrdinaryResumeCleanupResult{}, err
	}
	out = ordinaryCleanupResultFor(e, completed)
	if !e.AcceptsResult(out) {
		return OrdinaryResumeCleanupResult{}, ErrRecoveryRequired
	}
	// CKP-18: the deadline is decided above, against the completion time, and
	// never again. Every removal finished before the deadline, so a deadline or
	// cancellation reached while the receipt is written must not turn a durable
	// receipt into a reported failure. Only crash injection may interrupt here.
	if hook != nil {
		if err = hook("completion_stamped"); err != nil {
			return OrdinaryResumeCleanupResult{}, err
		}
	}
	if err = ordinaryCleanupWrite(s.root, e.Command.OperationID+".completed.json", out); err != nil {
		return OrdinaryResumeCleanupResult{}, err
	}
	if hook != nil {
		if err = hook("receipt_published"); err != nil {
			return OrdinaryResumeCleanupResult{}, err
		}
	}
	return out, nil
}
func verifyOrdinaryCleanupAbsent(ctx context.Context, root int, c OrdinaryResumeCleanupCommand, plan ordinaryCleanupPlan, shards []ordinaryCleanupShard) error {
	if !plan.validFor(c) {
		return ErrRecoveryRequired
	}
	for _, shard := range shards {
		tree, err := ordinaryCleanupShardTree(ctx, root, shard, c.Disposal.Command.Recovery.Command.Prepared.RuntimeUID)
		if err != nil {
			return err
		}
		n := len(tree.objects)
		tree.Close()
		if n != 0 {
			return ErrRecoveryRequired
		}
	}
	return ctx.Err()
}

func (f *PersistentFleet) LookupOrdinaryResumeCleanup(ctx context.Context, c OrdinaryResumeCleanupCommand) (out OrdinaryResumeCleanupResult, found bool, err error) {
	if !c.Valid() {
		return out, false, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Disposal.Command.Recovery.Command.Resume)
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
	if err = ordinaryCleanupRead(root, c.OperationID+".completed.json", &out); os.IsNotExist(err) {
		return OrdinaryResumeCleanupResult{}, false, nil
	} else if err != nil {
		return out, false, err
	}
	if !out.ValidFor(c) {
		return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
	}
	chain, err := ordinaryCleanupAuthority(call, root, m, c)
	if err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	plan, shards, err := ordinaryCleanupLoadPlan(root, c)
	if err != nil || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", plan) != out.PlanSHA256 {
		return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
	}
	if err = ordinaryCleanupPlanChain(m.p.Workspace, c, chain, plan); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	if err = ordinaryCleanupJournalInventory(root, c, plan); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	var record ordinaryCleanupExecutionIntent
	if err = ordinaryCleanupRead(root, ordinaryCleanupExecutionName(c.OperationID, out.Preparation.Repair.Generation), &record); err != nil || record.Version != 1 || !record.Execution.AcceptsResult(out) {
		return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
	}
	if err = ordinaryCleanupAbsent(call, m.p, c, chain); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	if err = verifyOrdinaryCleanupAbsent(call, root, c, plan, shards); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	if err = ordinaryCleanupParentInventory(call, m.p.Workspace, c, chain, true); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	if err = verifyOrdinaryCleanupCollections(call, m.p, c, chain); err != nil {
		return OrdinaryResumeCleanupResult{}, false, err
	}
	return out, true, nil
}
func (f *PersistentFleet) InspectOrdinaryResumeCleanup(ctx context.Context, c OrdinaryResumeCleanupCommand) (out OrdinaryResumeCleanupProgress, err error) {
	if !c.Valid() {
		return out, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Disposal.Command.Recovery.Command.Resume)
	if err != nil {
		return out, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.checkpointAbortLock(call); err != nil {
		return out, err
	}
	root, err := unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(root)
	if _, err = ordinaryCleanupAuthority(call, root, m, c); err != nil {
		return out, err
	}
	return ordinaryCleanupProgressAt(root, c)
}
func verifyOrdinaryCleanupCollections(ctx context.Context, p Profile, c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain) error {
	store, err := checkpoint.Open(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return err
	}
	defer store.Close()
	for _, s := range chain.Suspended {
		if s.Manifest.CheckpointID == c.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID {
			r, found, err := store.ReadOrdinaryTerminalCollectionMetadata(ctx, s.Manifest.CheckpointID, s.Manifest.SHA256())
			if err != nil || !found || r.Authority.OperationID != c.OperationID || r.Authority.RecoverySHA256 != c.Disposal.Command.Recovery.SHA256() || r.Authority.DisposalSHA256 != c.Disposal.SHA256() {
				return ErrRecoveryRequired
			}
		} else {
			r, found, err := store.ReadCollectionMetadata(ctx, s.Manifest.CheckpointID, s.Manifest.SHA256())
			if err != nil || !found || r.Ownership.Resume == nil {
				return ErrRecoveryRequired
			}
			accepted, ok := chain.Accepted[r.Ownership.Resume.OperationID]
			if !ok || r.Ownership.Runtime == nil || *r.Ownership.Runtime != accepted.Runtime || r.Ownership.ResumeExit == nil {
				return ErrRecoveryRequired
			}
			matched := false
			for _, successor := range chain.Suspended {
				if successor.SourceExit == *r.Ownership.ResumeExit {
					matched = true
				}
			}
			if !matched {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}
