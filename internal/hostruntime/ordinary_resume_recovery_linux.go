//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type ordinaryRecoveryInventory struct {
	Version              int                      `json:"version"`
	CommandSHA256        string                   `json:"command_sha256"`
	SourceEvidenceSHA256 string                   `json:"source_evidence_sha256"`
	Objects              []resumeRetirementObject `json:"objects"`
}
type ordinaryResumeRecoverySession struct {
	journal           *checkpointJournal // SEC-90 slice 3: persistent-checkpoints below root
	repair            *OrdinaryResumeRecoveryRepairCommand
	repairPreparation *OrdinaryResumeRecoveryRepairPreparation

	mu          sync.Mutex
	closed      bool
	command     OrdinaryResumeRecoveryCommand
	preparation OrdinaryResumeRecoveryPreparation
	manager     *PersistentManager
	root        int
	source      *ordinaryRecoverySource
	pool        *os.File
	resources   *recoveryResources
	backing     []*os.File
	inventory   ordinaryRecoveryInventory
	cancel      context.CancelFunc
	done        func()
}

func (s *ordinaryResumeRecoverySession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.journal.Close()
	if s.source != nil {
		s.source.Close()
	}
	for _, f := range s.backing {
		f.Close()
	}
	if s.resources != nil {
		s.resources.close()
	}
	if s.pool != nil {
		s.pool.Close()
	}
	if s.root >= 0 {
		unix.Close(s.root)
	}
	s.cancel()
	s.manager.mu.Unlock()
	s.done()
}
func ordinaryReadAt(root int, dir, name string, out any) error {
	parent, err := deleteOpen(root, dir)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	return ordinaryReadIn(parent, name, out)
}

// ordinaryReadIn is ordinaryReadAt below the journal directory parent the
// caller holds (SEC-90 slice 3); an absent journal (parent < 0) is ENOENT.
func ordinaryReadIn(parent int, name string, out any) error {
	if parent < 0 {
		return unix.ENOENT
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > CheckpointPrelaunchMaxBytes {
		return ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(f, CheckpointPrelaunchMaxBytes+1))
	if err != nil {
		return err
	}
	if err = decode(raw, out); err != nil {
		return err
	}
	// Records are published by fsynced no-replace renames, but a writer whose
	// destination fsync failed (or that died before it) leaves a name a power
	// cut may remove. Lookups report success and executors act on what this
	// returns, so make the entry durable first.
	if err = durableSyncFile(f, "read:"+name); err != nil {
		return err
	}
	return durableSyncDir(parent, "read:"+name)
}
func ordinaryStrictExecutorsAbsent(c OrdinaryResumeRecoveryCommand) error {
	// Any occupant, including a reused PID, is a refusal. Never signal it.
	for _, p := range []ProcessIdentity{c.Prepared.Helper, c.Launched.Process} {
		if _, err := ownershipProcess(p.PID); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func (s *ordinaryResumeRecoverySession) metadata(ctx context.Context) error {
	c := s.command
	var rootHeld, rootNamed unix.Stat_t
	if unix.Fstat(s.root, &rootHeld) != nil || unix.Lstat(s.manager.p.Workspace, &rootNamed) != nil || rootHeld.Dev != rootNamed.Dev || rootHeld.Ino != rootNamed.Ino || rootNamed.Mode&unix.S_IFMT != unix.S_IFDIR || rootNamed.Mode&07777 != 0700 || rootNamed.Uid != 0 {
		return ErrRecoveryRequired
	}
	if s.manager.session != nil || s.manager.p.UID != c.Prepared.RuntimeUID || s.manager.p.GID != c.Prepared.RuntimeGID || profileHash(s.manager.p) != c.Resume.ProfileSHA256 {
		return ErrRecoveryRequired
	}
	var resume ResumeCommand
	if err := ordinaryReadIn(s.journal.fd(), c.Resume.Identity.OperationID+".resume-intent.json", &resume); err != nil || resume.SHA256() != c.Resume.SHA256() {
		return ErrRecoveryRequired
	}
	prepared, err := readPersistentPrepared(s.manager.p.Workspace, c.Resume.Identity.OperationID)
	if err != nil || prepared != c.Prepared {
		return ErrRecoveryRequired
	}
	launched, err := readPersistentLaunched(s.manager.p.Workspace, c.Resume.Identity.OperationID)
	if err != nil || launched != c.Launched {
		return ErrRecoveryRequired
	}
	for _, suffix := range []string{".resumed.json", ".checkpoint-stop-intent.json", ".checkpoint-stopped.json", ".resume-exited.json", ".resume-recovery.json", ".abort-intent.json", ".aborted.json", ".resume-retirement-intent.json", ".resume-retired.json"} {
		if !os.IsNotExist(s.journal.lstat(c.Resume.Identity.OperationID + suffix)) {
			return ErrRecoveryRequired
		}
	}
	for _, family := range []struct {
		dir      string
		suffixes []string
	}{{"persistent", []string{".intent.json", ".started.json", ".stop-intent.json", ".stopped.json"}}, {"persistent-shutdown", []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"}}} {
		parent := filepath.Join(s.manager.p.Workspace, family.dir)
		if _, err := os.Lstat(parent); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := trusted(parent, true); err != nil {
			return err
		}
		for _, suffix := range family.suffixes {
			if _, err := os.Lstat(filepath.Join(parent, c.Resume.Identity.OperationID+suffix)); !os.IsNotExist(err) {
				return ErrRecoveryRequired
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(s.manager.p.Workspace, "checkpoint-deletions")); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	store, err := checkpoint.OpenReader(filepath.Join(s.manager.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return err
	}
	defer store.Close()
	manifest, owner, err := store.ReadOwnershipMetadata(ctx, c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256)
	if err != nil || manifest.SHA256() != c.Resume.ManifestSHA256 || checkpoint.OwnershipSHA256(owner) != checkpoint.OwnershipSHA256(c.ExpectedOwnership) {
		return ErrRecoveryRequired
	}
	var suspended SuspendResult
	if err = ordinaryReadIn(s.journal.fd(), c.Resume.Manifest.Source.SuspendOperationID+".suspended.json", &suspended); err != nil || !suspended.ValidFor(suspended.Command) || suspended.Manifest.SHA256() != manifest.SHA256() || c.ExpectedOwnership.SourceExit == nil || suspended.SourceExit != *c.ExpectedOwnership.SourceExit {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
func (s *ordinaryResumeRecoverySession) pinBacking(ctx context.Context) error {
	objects := []resumeRetirementObject{}
	for _, pair := range []struct {
		name string
		file *os.File
	}{{"work", s.resources.work}, {"jail", s.resources.jail}, {"root.ext4", s.resources.root}, {"data.ext4", s.resources.data}} {
		var st unix.Stat_t
		if unix.Fstat(int(pair.file.Fd()), &st) != nil {
			return ErrRecoveryRequired
		}
		objects = append(objects, retirementStat(pair.name, st))
	}
	for _, item := range []struct {
		name     string
		artifact checkpoint.Artifact
	}{{"checkpoint-memory.bin", s.command.Resume.Manifest.Artifacts.Memory}, {"checkpoint-state.bin", s.command.Resume.Manifest.Artifacts.State}} {
		fd, err := unix.Openat(int(s.resources.jail.Fd()), item.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), item.name)
		s.backing = append(s.backing, file)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0444 || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Nlink != 1 || st.Size != item.artifact.Bytes {
			return ErrRecoveryRequired
		}
		h, err := hashRetained(ctx, file, retainedDiskSeal{Bytes: item.artifact.Bytes})
		if err != nil || h.SHA256 != item.artifact.SHA256 {
			return ErrRecoveryRequired
		}
		object := retirementStat(item.name, st)
		object.SHA256 = h.SHA256
		objects = append(objects, object)
	}
	s.inventory = ordinaryRecoveryInventory{Version: 1, CommandSHA256: s.command.SHA256(), SourceEvidenceSHA256: s.source.sourceEvidenceSHA256, Objects: objects}
	return nil
}
func (s *ordinaryResumeRecoverySession) revalidateBacking() error {
	if len(s.inventory.Objects) != 6 || len(s.backing) != 2 {
		return ErrRecoveryRequired
	}
	files := []*os.File{s.resources.work, s.resources.jail, s.resources.root, s.resources.data, s.backing[0], s.backing[1]}
	work, err := transitionRecoveryWorkRoot(s.manager.p, s.command.Prepared, false)
	if err != nil {
		return err
	}
	jail := filepath.Join(work, "jails", "firecracker", s.command.Prepared.OperationID, "root")
	paths := []string{work, jail, filepath.Join(jail, "root.ext4"), filepath.Join(jail, "data.ext4"), filepath.Join(jail, "checkpoint-memory.bin"), filepath.Join(jail, "checkpoint-state.bin")}
	for i, file := range files {
		expected := s.inventory.Objects[i]
		var held, named unix.Stat_t
		if unix.Fstat(int(file.Fd()), &held) != nil || unix.Lstat(paths[i], &named) != nil {
			return ErrRecoveryRequired
		}
		old := expected
		old.SHA256 = ""
		if retirementStat(expected.Name, held) != old || retirementStat(expected.Name, named) != old {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func (f *PersistentFleet) PrepareOrdinaryResumeRecovery(ctx context.Context, q OrdinaryResumeRecoveryPreparationRequest, public string) (out OrdinaryResumeRecoveryPreparation, err error) {
	return f.prepareOrdinaryResumeRecoveryBound(ctx, q, public, nil)
}
func (f *PersistentFleet) prepareOrdinaryResumeRecoveryBound(ctx context.Context, q OrdinaryResumeRecoveryPreparationRequest, public string, repair *OrdinaryResumeRecoveryRepairCommand) (out OrdinaryResumeRecoveryPreparation, err error) {
	if !q.ValidAt(time.Now().UTC()) {
		return out, ErrInvalid
	}
	f.mu.Lock()
	policy := f.ordinaryRecoveryPolicy
	f.mu.Unlock()
	if policy == nil || !policy.Matches(q.Command) {
		return out, ErrRecoveryRequired
	}
	work, cancel := context.WithDeadline(f.ctx, q.ExpiresAt)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	m, done, call, err := f.checkpointPrelaunchManager(work, q.Command.Resume)
	if err != nil {
		cancel()
		return out, err
	}
	m.mu.Lock()
	s := &ordinaryResumeRecoverySession{repair: repair, command: q.Command, manager: m, root: -1, cancel: cancel, done: func() { done(); m.releasePrelaunchBorrowedLock(f) }}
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
	if err = s.metadata(call); err != nil {
		return out, err
	}
	if !os.IsNotExist(s.journal.lstat(q.Command.Resume.Identity.OperationID + ".ordinary-terminal.json")) {
		return out, ErrRecoveryRequired
	} // committed receipts must use exact lookup
	if err = ordinaryRecoveryPriorExecution(s.journal.fd(), q.Command, repair); err != nil {
		return out, err
	}
	s.source, err = f.pinOrdinaryRecoverySource(call, q.Command, *policy, public)
	if err != nil {
		return out, err
	}
	if err = ordinaryStrictExecutorsAbsent(q.Command); err != nil {
		return out, err
	}
	s.pool, err = poolLock(call)
	if err != nil {
		return out, err
	}
	s.resources, err = inspectRecoveryResources(call, m.p, q.Command.Prepared, q.Command.Launched)
	if err != nil {
		return out, err
	}
	if _, err = transitionOwnedProcessesAbsent(call, "/proc", q.Command.Prepared.RuntimeUID); err != nil {
		return out, err
	}
	if err = s.pinBacking(call); err != nil {
		return out, err
	}
	if err = ordinaryStrictExecutorsAbsent(q.Command); err != nil {
		return out, err
	}
	if err = s.source.Revalidate(call, q.Command); err != nil {
		return out, err
	}
	var prior OrdinaryResumeRecoveryCommand
	readErr := ordinaryReadIn(s.journal.fd(), q.Command.Resume.Identity.OperationID+".ordinary-terminal-intent.json", &prior)
	if readErr == nil && prior.SHA256() != q.Command.SHA256() {
		return out, ErrProfileConflict
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return out, readErr
	}
	var inventory ordinaryRecoveryInventory
	readErr = ordinaryReadAt(s.root, "ordinary-resume-recovery", q.Command.Resume.Identity.OperationID+".inventory.json", &inventory)
	if readErr == nil && snapshotHash(inventory) != snapshotHash(s.inventory) {
		return out, ErrRecoveryRequired
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return out, readErr
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	out = OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: hex.EncodeToString(nonce[:]), InventorySHA256: snapshotHash(s.inventory), SourceEvidenceSHA256: s.source.sourceEvidenceSHA256, Executor: s.source.executor, PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if !out.ValidFor(q.Command) || !out.PreparedAt.Before(q.ExpiresAt) {
		return OrdinaryResumeRecoveryPreparation{}, ErrRecoveryRequired
	}
	s.preparation = out
	f.mu.Lock()
	if f.ordinaryRecoverySessions == nil {
		f.ordinaryRecoverySessions = map[string]*ordinaryResumeRecoverySession{}
	}
	f.ordinaryRecoverySessions[out.SessionID] = s
	f.mu.Unlock()
	keep = true
	go func() {
		<-work.Done()
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
		f.mu.Lock()
		delete(f.ordinaryRecoverySessions, out.SessionID)
		f.mu.Unlock()
	}()
	return out, nil
}
func (f *PersistentFleet) ExecuteOrdinaryResumeRecovery(ctx context.Context, e OrdinaryResumeRecoveryExecution) (OrdinaryResumeRecoveryResult, error) {
	return f.executeOrdinaryResumeRecovery(ctx, e, nil)
}
func (f *PersistentFleet) executeOrdinaryResumeRecovery(ctx context.Context, e OrdinaryResumeRecoveryExecution, hook func(string) error) (out OrdinaryResumeRecoveryResult, err error) {
	return f.executeOrdinaryResumeRecoveryBound(ctx, e, nil, hook)
}
func (f *PersistentFleet) executeOrdinaryResumeRecoveryBound(ctx context.Context, e OrdinaryResumeRecoveryExecution, repair *OrdinaryResumeRecoveryRepairExecution, hook func(string) error) (out OrdinaryResumeRecoveryResult, err error) {
	if !e.Valid() || time.Now().Before(e.Command.NotBefore) {
		return out, ErrInvalid
	}
	f.mu.Lock()
	s := f.ordinaryRecoverySessions[e.Preparation.SessionID]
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
	if repair == nil && s.repair != nil || repair != nil && (s.repair == nil || s.repairPreparation == nil || !repair.Valid() || repair.Repair.SHA256() != s.repair.SHA256() || repair.Preparation != *s.repairPreparation || repair.OrdinaryExecution().SHA256() != e.SHA256()) {
		return out, ErrRecoveryRequired
	}
	if err = s.metadata(ctx); err != nil {
		return out, err
	}
	if err = s.source.Revalidate(ctx, e.Command); err != nil {
		return out, err
	}
	if err = s.revalidateBacking(); err != nil {
		return out, err
	}
	if err = ordinaryStrictExecutorsAbsent(e.Command); err != nil {
		return out, err
	}
	before, err := transitionOwnedProcessesAbsent(ctx, "/proc", e.Command.Prepared.RuntimeUID)
	if err != nil {
		return out, err
	}
	// Reinspect named resources immediately before any mutation; a replacement
	// object is never covered by the preparation's original pinned descriptors.
	fresh, err := inspectRecoveryResources(ctx, s.manager.p, e.Command.Prepared, e.Command.Launched)
	if err != nil {
		return out, err
	}
	fresh.close()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	directory, err := retirementEnsureDirectory(s.root, "ordinary-resume-recovery")
	if err != nil {
		return out, err
	}
	unix.Close(directory)
	name := e.Command.Resume.Identity.OperationID
	if err = ordinaryRecoveryPriorExecution(s.journal.fd(), e.Command, s.repair); err != nil {
		return out, err
	}
	executionName := name + ".ordinary-execution-intent.json"
	var executionRecord any = e
	if repair != nil {
		executionName = repair.Repair.RepairID + ".ordinary-repair-intent.json"
		executionRecord = *repair
	}
	if err = retirementWriteExactAtFrom(s.root, s.journal.fd(), executionName, executionRecord, "ordinary-resume-recovery"); err != nil {
		return out, err
	}
	if hook != nil {
		if err = hook("execution_intent_published"); err != nil {
			return out, err
		}
	}
	if err = retirementWriteExactAtFrom(s.root, s.journal.fd(), name+".ordinary-terminal-intent.json", e.Command, "ordinary-resume-recovery"); err != nil {
		return out, err
	}
	if hook != nil {
		if err = hook("fence_published"); err != nil {
			return out, err
		}
	}
	if err = retirementWriteExactFrom(s.root, "ordinary-resume-recovery", name+".inventory.json", s.inventory, "ordinary-resume-recovery"); err != nil {
		return out, err
	}
	if hook != nil {
		if err = hook("inventory_published"); err != nil {
			return out, err
		}
	}
	if err = ordinaryStrictExecutorsAbsent(e.Command); err != nil {
		return out, err
	}
	if err = drainRecoveryResources(ctx, s.manager.p, e.Command.Prepared, s.resources); err != nil {
		return out, err
	}
	if hook != nil {
		if err = hook("resources_drained"); err != nil {
			return out, err
		}
	}
	if err = s.revalidateBacking(); err != nil {
		return out, err
	}
	if err = ordinaryStrictExecutorsAbsent(e.Command); err != nil {
		return out, err
	}
	after, err := transitionOwnedProcessesAbsent(ctx, "/proc", e.Command.Prepared.RuntimeUID)
	if err != nil {
		return out, err
	}
	if err = s.source.Revalidate(ctx, e.Command); err != nil {
		return out, err
	}
	for _, path := range []string{s.resources.cgPath, s.resources.nsPath} {
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return out, ErrRecoveryRequired
		}
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt. No deadline or cancellation may turn the
	// published receipt into a reported failure; only crash injection may
	// interrupt after the stamp.
	completed, err := receiptCompletionTime(ctx, e.Preparation.ExpiresAt)
	if err != nil {
		return out, err
	}
	out = OrdinaryResumeRecoveryResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), FenceSHA256: e.Command.FenceSHA256(), ProcessInventorySHA256: snapshotHash(struct{ Before, After string }{before, after}), ResourceInventorySHA256: snapshotHash(struct {
		Inventory string
		Drained   bool
	}{snapshotHash(s.inventory), true}), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: completed}
	if !e.AcceptsResult(out) {
		return OrdinaryResumeRecoveryResult{}, ErrRecoveryRequired
	}
	if hook != nil {
		if err = hook("completion_stamped"); err != nil {
			return OrdinaryResumeRecoveryResult{}, err
		}
	}
	if err = retirementWriteExactAtFrom(s.root, s.journal.fd(), name+".ordinary-terminal.json", out, "ordinary-resume-recovery"); err != nil {
		return OrdinaryResumeRecoveryResult{}, err
	}
	if hook != nil {
		if err = hook("receipt_published"); err != nil {
			return OrdinaryResumeRecoveryResult{}, err
		}
	}
	return out, nil
}

// LookupOrdinaryResumeRecovery returns only a committed terminal drain receipt.
// It does not synthesize ordinary resume success or release checkpoint ownership.
func (f *PersistentFleet) LookupOrdinaryResumeRecovery(ctx context.Context, c OrdinaryResumeRecoveryCommand) (out OrdinaryResumeRecoveryResult, found bool, err error) {
	return f.lookupOrdinaryResumeRecoveryBound(ctx, c, nil)
}
func (f *PersistentFleet) lookupOrdinaryResumeRecoveryBound(ctx context.Context, c OrdinaryResumeRecoveryCommand, validate func(int, OrdinaryResumeRecoveryResult) error) (out OrdinaryResumeRecoveryResult, found bool, err error) {
	if !c.Valid() {
		return out, false, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Resume)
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
	// SEC-90 slice 3: the journal is opened once below the pinned
	// workspace; the records and the metadata are read below it.
	journal, err := openCheckpointJournalIn(root, m.p.Workspace)
	if err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	defer journal.Close()
	id := c.Resume.Identity.OperationID
	err = ordinaryReadIn(journal.fd(), id+".ordinary-terminal.json", &out)
	if os.IsNotExist(err) {
		return OrdinaryResumeRecoveryResult{}, false, nil
	}
	if err != nil || !out.ValidFor(c) {
		return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
	}
	var intent OrdinaryResumeRecoveryCommand
	if ordinaryReadIn(journal.fd(), id+".ordinary-terminal-intent.json", &intent) != nil || intent.SHA256() != c.SHA256() {
		return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
	}
	var inventory ordinaryRecoveryInventory
	if ordinaryReadAt(root, "ordinary-resume-recovery", id+".inventory.json", &inventory) != nil || snapshotHash(inventory) != out.Preparation.InventorySHA256 || inventory.SourceEvidenceSHA256 != out.Preparation.SourceEvidenceSHA256 {
		return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
	}
	s := &ordinaryResumeRecoverySession{command: c, manager: m, root: root, journal: journal, source: &ordinaryRecoverySource{sourceEvidenceSHA256: inventory.SourceEvidenceSHA256}}
	if err = s.metadata(call); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	if err = ordinaryStrictExecutorsAbsent(c); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	pool, err := poolLock(call)
	if err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	defer pool.Close()
	s.resources, err = inspectRecoveryResources(call, m.p, c.Prepared, c.Launched)
	if err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	defer s.resources.close()
	defer func() {
		for _, file := range s.backing {
			file.Close()
		}
	}()
	if err = s.pinBacking(call); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	if snapshotHash(s.inventory) != snapshotHash(inventory) {
		return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
	}
	if err = s.revalidateBacking(); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	if _, err = transitionOwnedProcessesAbsent(call, "/proc", c.Prepared.RuntimeUID); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	for _, path := range []string{s.resources.cgPath, s.resources.nsPath} {
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return OrdinaryResumeRecoveryResult{}, false, ErrRecoveryRequired
		}
	}
	if err = call.Err(); err != nil {
		return OrdinaryResumeRecoveryResult{}, false, err
	}
	if validate != nil {
		if err = validate(root, out); err != nil {
			return OrdinaryResumeRecoveryResult{}, false, err
		}
	}
	return out, true, nil
}
