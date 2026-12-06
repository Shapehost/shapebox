package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// The host abort of a suspend that failed after its durable intent (CKP-105
// follow-up, slice S3 of docs/design/checkpoint-post-pause-recovery.md §4.3):
// option B carried out as A. Under a CP command bound to an abortable (R0/R1)
// observation the helper re-classifies the residue, writes an abort intent,
// removes every RAM copy the suspend left (jail snapshot outputs and capture
// staging) by identity, re-checks that the store holds no publication trace,
// resumes the paused guest in the same process, syncs its clock and writes an
// idempotent receipt. The suspend intent then counts as settled.

// SuspendAbortObservationLife bounds the age of the observation an abort
// command may bind: an abortable observation stands 5 minutes (S2, §10.2).
const SuspendAbortObservationLife = 5 * time.Minute

// suspendAbortRecordBound bounds the steps after the Resume is sent (§4.3:
// they only record what happened and finish even if the grant expires).
const suspendAbortRecordBound = 10 * time.Second

// suspendAbortClockBound bounds the guest clock sync after the resume.
const suspendAbortClockBound = 3 * time.Second

// Abort clock sync outcomes.
const (
	SuspendAbortClockSynced    = "synced"
	SuspendAbortClockFailed    = "failed"
	SuspendAbortClockNotNeeded = "not_needed"
)

// Journal names of the abort, keyed by the suspend operation.
const (
	suspendAbortIntentSuffix  = ".suspend-abort-intent.json"
	suspendAbortReceiptSuffix = ".suspend-aborted.json"
	suspendIntentSuffix       = ".suspend-intent.json"
)

// Typed refusals of the abort. None of them changed anything that a later
// probe or abort cannot account for.
var (
	// ErrSuspendAbortObservationStale: the class, runtime identity or
	// residue differs from the observation the command binds (§4.3 step 2).
	ErrSuspendAbortObservationStale = errors.New("suspend abort observation stale")
	// ErrSuspendAbortPublicationTraced: the store holds a trace of a
	// publication for the checkpoint (R2, §4.3 steps 3 and 6).
	ErrSuspendAbortPublicationTraced = errors.New("suspend abort publication traced")
	// ErrSuspendAbortOwnerLost: this helper holds no live source session for
	// the suspend (a helper restart, an exited VMM, a changed identity: R4).
	ErrSuspendAbortOwnerLost = errors.New("suspend abort owner lost")
)

// SuspendAbortCommand is the CP's command to abort one unsettled suspend back
// to running. It embeds the abortable observation it was admitted on; the
// helper re-classifies and refuses when the residue has changed since.
type SuspendAbortCommand struct {
	Version     int                        `json:"version"`
	OperationID string                     `json:"operation_id"`
	Observation SuspendRecoveryObservation `json:"observation"`
	IssuedAt    time.Time                  `json:"issued_at"`
}

// Suspend is the suspend command the abort settles.
func (c SuspendAbortCommand) Suspend() SuspendCommand { return c.Observation.Probe.Suspend }

func (c SuspendAbortCommand) Valid() bool {
	o := c.Observation
	if c.Version != 1 || !operationPattern.MatchString(c.OperationID) || !o.ValidFor(o.Probe) || !SuspendResidueAbortable(o.Class) || o.Runtime == nil {
		return false
	}
	if !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(o.ObservedAt) || c.IssuedAt.Sub(o.ObservedAt) > SuspendAbortObservationLife {
		return false
	}
	s := o.Probe.Suspend
	for _, id := range []string{s.Source.SuspendOperationID, s.Source.StartOperationID, s.Source.DiskOwnerOperationID, s.CheckpointID, o.Probe.ChallengeID} {
		if id == c.OperationID {
			return false
		}
	}
	return true
}

// ObservationSHA256 is the digest of the bound observation.
func (c SuspendAbortCommand) ObservationSHA256() string { return c.Observation.SHA256() }

func (c SuspendAbortCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-suspend-abort/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// SuspendAbortResult is the helper's durable receipt of one abort.
//
//   - Class is the class re-classified when this receipt's attempt began: the
//     observed class, or R0 where R1 was observed and an earlier attempt of
//     this abort's intent already resumed the guest.
//   - Runtime is the source runtime after the resume; it equals the
//     observation's: the guest ran on in the same process.
//   - Removed is the observed residue, every object of which is now absent.
//   - ResumeSentAt is when this attempt sent the Resume; it is set exactly
//     when the attempt found the guest paused (Class R1).
//   - ClockSync is the bounded guest clock sync after a pause; a failed sync
//     does not undo the resume.
type SuspendAbortResult struct {
	Version       int                        `json:"version"`
	Command       SuspendAbortCommand        `json:"command"`
	CommandSHA256 string                     `json:"command_sha256"`
	Class         SuspendResidueClass        `json:"class"`
	Runtime       checkpoint.RuntimeIdentity `json:"runtime"`
	Removed       []SuspendResidueObject     `json:"removed"`
	ResumeSentAt  *time.Time                 `json:"resume_sent_at,omitempty"`
	ClockSync     string                     `json:"clock_sync"`
	CompletedAt   time.Time                  `json:"completed_at"`
}

func (r SuspendAbortResult) ValidFor(c SuspendAbortCommand) bool {
	if r.Version != 1 || !c.Valid() || r.CommandSHA256 != c.SHA256() || r.Command.SHA256() != r.CommandSHA256 {
		return false
	}
	o := c.Observation
	if !SuspendResidueAbortable(r.Class) || (r.Class != o.Class && !(o.Class == SuspendResiduePausedUnpublished && r.Class == SuspendResidueRunningUnpublished)) {
		return false
	}
	if r.Runtime != *o.Runtime || r.Removed == nil || len(r.Removed) != len(o.Residue) {
		return false
	}
	for i := range r.Removed {
		if r.Removed[i] != o.Residue[i] {
			return false
		}
	}
	want := SuspendAbortClockNotNeeded
	if o.Class == SuspendResiduePausedUnpublished {
		if r.ClockSync != SuspendAbortClockSynced && r.ClockSync != SuspendAbortClockFailed {
			return false
		}
		want = r.ClockSync
	}
	if r.ClockSync != want || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(c.IssuedAt) {
		return false
	}
	if (r.ResumeSentAt != nil) != (r.Class == SuspendResiduePausedUnpublished) {
		return false
	}
	if r.ResumeSentAt != nil && (!checkpointTime(*r.ResumeSentAt) || r.ResumeSentAt.Before(c.IssuedAt) || r.ResumeSentAt.After(r.CompletedAt)) {
		return false
	}
	return true
}

// AuthorityAt is the time at which the abort grant must have held for this
// receipt: the Resume send when one was sent (the steps after it only
// record), else the completion (§4.3).
func (r SuspendAbortResult) AuthorityAt() time.Time {
	if r.ResumeSentAt != nil {
		return *r.ResumeSentAt
	}
	return r.CompletedAt
}

// suspendAbortBackend is the live source session the abort drives: the probe's
// owner facts plus the Firecracker state, the Resume, the running check and
// the guest clock sync. persistentSession implements it on Linux.
type suspendAbortBackend interface {
	suspendResidueLive
	// suspendAbortVMState answers Firecracker's VM state with one bounded
	// Inspect ("Running" or "Paused").
	suspendAbortVMState(context.Context) (string, error)
	// suspendAbortResume sends PATCH /vm {"state":"Resumed"} once.
	suspendAbortResume(context.Context) error
	// suspendAbortRunning requires the VM Running with its runtime isolation
	// intact and returns the exact runtime identity.
	suspendAbortRunning(context.Context) (checkpoint.RuntimeIdentity, error)
	// suspendAbortClockSync runs guest-clock-sync-v1.
	suspendAbortClockSync(context.Context) error
}

// suspendRecoveryManager binds a suspend source to its fleet owner, enters the
// fleet's checkpoint-activity gate for it, and returns its manager. It never
// creates one: a restarted helper borrows the workspace lock (the caller
// takes it), as the resume recovery probe does.
func (f *PersistentFleet) suspendRecoveryManager(ctx context.Context, src checkpoint.Source) (*PersistentManager, context.Context, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, err := f.entries()
	if err != nil {
		return nil, nil, nil, err
	}
	entry, ok := entries[src.StartOperationID]
	if !ok || entry.CommandSHA256 != src.StartCommandSHA256 || entry.Owner != src.DiskOwnerOperationID {
		return nil, nil, nil, ErrProfileConflict
	}
	m := f.managers[entry.Owner]
	if m == nil {
		// Do not use manager(): it creates directories and starts sweepers.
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
	call, done, err := f.beginRecoveryObservationLocked(ctx, entry.Owner)
	if err != nil {
		return nil, nil, nil, err
	}
	return m, call, done, nil
}

// borrowWorkspaceLockLocked takes the workspace lock of a manager without a
// session (a restarted helper) and returns its release. A manager with a
// session already holds it.
func (m *PersistentManager) borrowWorkspaceLockLocked() (func(), error) {
	if m.lock != nil {
		return func() {}, nil
	}
	if m.session != nil {
		return nil, ErrRecoveryRequired
	}
	lock, err := persistentProfileLock(m.p)
	if err != nil {
		return nil, err
	}
	m.lock = lock
	return func() { m.lock.Close(); m.lock = nil }, nil
}

// AbortSuspendReceipt aborts one unsettled suspend back to running and
// returns its receipt with the replay marker (CKP-100).
func (f *PersistentFleet) AbortSuspendReceipt(ctx context.Context, c SuspendAbortCommand) (ExecutedReceipt[SuspendAbortResult], error) {
	return f.abortSuspendReceipt(ctx, c, nil)
}

func (f *PersistentFleet) abortSuspendReceipt(ctx context.Context, c SuspendAbortCommand, hook func(string) error) (ExecutedReceipt[SuspendAbortResult], error) {
	var z ExecutedReceipt[SuspendAbortResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	m, call, done, err := f.suspendRecoveryManager(ctx, c.Suspend().Source)
	if err != nil {
		return z, err
	}
	defer done()
	return m.abortSuspendReceipt(call, c, hook)
}

// LookupSuspendAbort answers from the journal alone: the receipt when there is
// one, and whether this command's abort intent exists without one
// (intent_without_result).
func (f *PersistentFleet) LookupSuspendAbort(ctx context.Context, c SuspendAbortCommand) (SuspendAbortResult, bool, bool, error) {
	var z SuspendAbortResult
	if !c.Valid() {
		return z, false, false, ErrInvalid
	}
	m, call, done, err := f.suspendRecoveryManager(ctx, c.Suspend().Source)
	if err != nil {
		return z, false, false, err
	}
	defer done()
	return m.LookupSuspendAbort(call, c)
}

func (m *PersistentManager) LookupSuspendAbort(ctx context.Context, c SuspendAbortCommand) (SuspendAbortResult, bool, bool, error) {
	var z SuspendAbortResult
	if !c.Valid() {
		return z, false, false, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return z, false, false, ErrRecoveryRequired
	}
	release, err := m.borrowWorkspaceLockLocked()
	if err != nil {
		return z, false, false, err
	}
	defer release()
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return z, false, false, err
	}
	id := c.Suspend().Source.SuspendOperationID
	if r, ok := g.suspendAborted[id]; ok {
		if r.Command.SHA256() != c.SHA256() {
			return z, false, false, ErrProfileConflict
		}
		return r, true, true, nil
	}
	if old, ok := g.suspendAborts[id]; ok {
		if old.SHA256() != c.SHA256() {
			return z, false, false, ErrProfileConflict
		}
		return z, false, true, nil
	}
	return z, false, false, nil
}

func sameSuspendResidue(a, b []SuspendResidueObject) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// suspendResidueSubset reports whether every object of part is one of all.
func suspendResidueSubset(part, all []SuspendResidueObject) bool {
	for _, p := range part {
		found := false
		for _, a := range all {
			if p == a {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// abortSuspendReceipt is §4.3's helper action. hook, in tests, fails or acts at
// a named boundary: "classified", "intent_written", "removed:<name>",
// "residue_removed", "before_resume", "before_receipt".
func (m *PersistentManager) abortSuspendReceipt(ctx context.Context, c SuspendAbortCommand, hook func(string) error) (ExecutedReceipt[SuspendAbortResult], error) {
	var z ExecutedReceipt[SuspendAbortResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return z, ErrRecoveryRequired
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	release, err := m.borrowWorkspaceLockLocked()
	if err != nil {
		return z, err
	}
	defer release()
	s := c.Suspend()
	id := s.Source.SuspendOperationID
	o := c.Observation
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return z, err
	}
	// Step 1: the receipt answers for itself.
	if r, ok := g.suspendAborted[id]; ok {
		if r.Command.SHA256() != c.SHA256() {
			return z, ErrProfileConflict
		}
		return replayedReceipt(r), nil
	}
	existing, replay := g.suspendAborts[id]
	if replay && existing.SHA256() != c.SHA256() {
		return z, ErrProfileConflict
	}
	if intent, ok := g.suspends[id]; !ok || intent.SHA256() != s.SHA256() {
		return z, ErrRecoveryRequired
	}
	// Step 2: re-classify under the manager lock, live half first.
	b, live := m.session.(suspendAbortBackend)
	if m.session == nil || !live || m.active.State != "suspending" || m.active.OperationID != s.Source.StartOperationID || m.active.CommandSHA256 != s.Source.StartCommandSHA256 {
		return z, ErrSuspendAbortOwnerLost
	}
	owner, runtime, jailfd := b.observeSuspendResidueOwner(ctx)
	if err = ctx.Err(); err != nil {
		return z, err
	}
	facts, err := observeSuspendResidueDurable(ctx, m.p, s, jailfd)
	if err != nil {
		return z, err
	}
	facts.Owner = owner
	// Step 3: a publication trace stops the abort before it writes or
	// removes anything; the capture staging is the input R2 handling needs.
	if facts.Store.Any() {
		return z, ErrSuspendAbortPublicationTraced
	}
	if facts.Foreign {
		return z, ErrSuspendAbortObservationStale
	}
	class, residue, err := classifySuspendResidue(facts)
	if errors.Is(err, errSuspendResidueUndecided) {
		return z, ErrSuspendRecoveryUndecided
	}
	if err != nil {
		return z, err
	}
	if class == SuspendResidueOwnerLost {
		return z, ErrSuspendAbortOwnerLost
	}
	if !SuspendResidueAbortable(class) || runtime == nil || *runtime != *o.Runtime {
		return z, ErrSuspendAbortObservationStale
	}
	if replay {
		// An earlier attempt of this intent may have removed part of the
		// residue and resumed the guest: R1 may become R0, never the reverse.
		if (class != o.Class && !(o.Class == SuspendResiduePausedUnpublished && class == SuspendResidueRunningUnpublished)) || !suspendResidueSubset(residue, o.Residue) {
			return z, ErrSuspendAbortObservationStale
		}
	} else if class != o.Class || !sameSuspendResidue(residue, o.Residue) {
		return z, ErrSuspendAbortObservationStale
	}
	if err = receiptHook(hook, "classified"); err != nil {
		return z, err
	}
	if err = ctx.Err(); err != nil {
		return z, err
	}
	// Step 4: the durable intent before the first unlink.
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	if !replay {
		if err = writeExclusive(dir, id+suspendAbortIntentSuffix, c); err != nil {
			return z, err
		}
	}
	if err = receiptHook(hook, "intent_written"); err != nil {
		return z, err
	}
	// Step 5: every RAM copy goes before the guest runs again. A missing
	// object is accepted only under an intent an earlier attempt wrote.
	if err = removeSuspendResidue(m.p, s, jailfd, o.Residue, replay, func(name string) error { return receiptHook(hook, "removed:"+name) }); err != nil {
		return z, err
	}
	if err = receiptHook(hook, "residue_removed"); err != nil {
		return z, err
	}
	// Step 6: under the manager lock nothing here publishes; a trace now is
	// a foreign writer. No receipt.
	trace, err := suspendPublicationTrace(ctx, m.p, s.CheckpointID)
	if err != nil {
		return z, err
	}
	if trace.Any() {
		return z, ErrSuspendAbortPublicationTraced
	}
	// Step 7: Resume once per grant, only while the grant holds.
	state, err := b.suspendAbortVMState(ctx)
	if err != nil {
		return z, err
	}
	record := ctx
	var sent *time.Time
	switch {
	case state == "Running" && class == SuspendResidueRunningUnpublished:
	case state == "Paused" && class == SuspendResiduePausedUnpublished:
		if err = receiptHook(hook, "before_resume"); err != nil {
			return z, err
		}
		if err = ctx.Err(); err != nil {
			return z, err
		}
		at := time.Now().UTC()
		if deadline, ok := ctx.Deadline(); ok && !at.Before(deadline) {
			return z, context.DeadlineExceeded
		}
		sent = &at
		// From the send on the abort only records what happened, under its
		// own fixed bound: an expired grant must not turn a resumed guest
		// into an unrecorded one.
		var cancel context.CancelFunc
		record, cancel = context.WithTimeout(context.WithoutCancel(ctx), suspendAbortRecordBound)
		defer cancel()
		// A lost response is decided by the running check below; a guest
		// still paused leaves no receipt and the next grant resumes again.
		_ = b.suspendAbortResume(record)
	default:
		return z, ErrSuspendAbortObservationStale
	}
	identity, err := b.suspendAbortRunning(record)
	if err != nil {
		return z, err
	}
	if identity != *o.Runtime {
		return z, ErrRecoveryRequired
	}
	// Step 8: the guest's realtime clock jumped by the pause.
	clock := SuspendAbortClockNotNeeded
	if o.Class == SuspendResiduePausedUnpublished {
		call, cancel := context.WithTimeout(record, suspendAbortClockBound)
		clock = SuspendAbortClockSynced
		if b.suspendAbortClockSync(call) != nil {
			clock = SuspendAbortClockFailed
		}
		cancel()
	}
	// Step 9: the receipt. Without a Resume the completion itself must lie
	// inside the grant (CKP-18).
	completed := time.Now().UTC()
	if sent == nil {
		if completed, err = receiptCompletionTime(ctx, time.Time{}); err != nil {
			return z, err
		}
	}
	r := SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: class, Runtime: identity, Removed: append([]SuspendResidueObject{}, o.Residue...), ResumeSentAt: sent, ClockSync: clock, CompletedAt: completed}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = receiptHook(hook, "before_receipt"); err != nil {
		return z, err
	}
	if err = writeExclusive(dir, id+suspendAbortReceiptSuffix, r); err != nil {
		return z, err
	}
	// Step 10: guest requests are admitted again.
	m.active.State = "running"
	m.suspendFailure = nil
	return freshReceipt(r), nil
}

// settledSuspendJournal is the one predicate for "every checkpoint record of
// this owner is a settled suspend" (§4.4): dir holds, for each of its suspend
// operations, exactly the suspend intent, the abort intent and the abort
// receipt, each strictly decoded and bound to the others. Such an owner is an
// ordinary owner again: the lifecycle fence, and through it the checkpoint
// stop path and the helper shutdown classification, give it ordinary rules.
func settledSuspendJournal(dir string, names []string) bool {
	if len(names) == 0 || len(names)%3 != 0 {
		return false
	}
	ids := map[string]int{}
	for _, name := range names {
		matched := false
		for _, suffix := range []string{suspendAbortIntentSuffix, suspendAbortReceiptSuffix, suspendIntentSuffix} {
			if id, ok := strings.CutSuffix(name, suffix); ok && operationPattern.MatchString(id) {
				ids[id]++
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	read := func(name string, out any) bool {
		raw, err := readJournalFile(filepath.Join(dir, name), true)
		return err == nil && decode(raw, out) == nil
	}
	for id, n := range ids {
		var intent SuspendCommand
		var abort SuspendAbortCommand
		var receipt SuspendAbortResult
		if n != 3 || !read(id+suspendIntentSuffix, &intent) || !read(id+suspendAbortIntentSuffix, &abort) || !read(id+suspendAbortReceiptSuffix, &receipt) {
			return false
		}
		if !intent.Valid() || intent.Source.SuspendOperationID != id || abort.Suspend().SHA256() != intent.SHA256() || !receipt.ValidFor(abort) {
			return false
		}
	}
	// One directory barrier for every record read above: the names that
	// lift the fence are durable.
	return syncDir(dir) == nil
}
