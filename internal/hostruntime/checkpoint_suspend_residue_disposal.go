package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// The R4 residue disposal of a suspend that failed after its durable intent
// (CKP-105 follow-up, slice S5b of docs/design/checkpoint-post-pause-
// recovery.md §3.4 and §5). When the suspend's source owner is lost (R4: a
// helper restart, a VMM crash or a reboot ended the paused guest) and nothing
// was published, the RAM copies the suspend left at rest (the jail snapshot
// outputs and the capture staging) are the only remaining copies of the lost
// guest's memory. Under a CP command that the platform operator alone admits
// (owner decision Q6) and that binds a held owner_lost observation, the helper
// re-classifies the residue, writes a durable intent, removes each object by
// identity, re-checks that the store holds no publication trace, and writes
// <suspend>.suspend-failed.json. No guest is involved. The suspend intent then
// counts as settled, and the owner is an ordinary dead owner that leaves
// service only by delete.

// Journal names of the disposal, keyed by the suspend operation.
const (
	suspendDisposeIntentSuffix = ".suspend-dispose-intent.json"
	suspendFailedSuffix        = ".suspend-failed.json"
)

// Typed refusals of the disposal. None of them changed anything.
var (
	// ErrSuspendDisposalStale: the class or the residue differs from the
	// owner_lost observation the command binds.
	ErrSuspendDisposalStale = errors.New("suspend residue disposal observation stale")
	// ErrSuspendDisposalPublicationTraced: the store holds a trace of a
	// publication for the checkpoint (R2); the capture staging is the input
	// the CKP-10 operator disposal needs, so nothing is removed.
	ErrSuspendDisposalPublicationTraced = errors.New("suspend residue disposal publication traced")
	// ErrSuspendDisposalOwnerLive: this helper holds the exact live source of
	// the suspend; R0/R1 go to the abort, never to the disposal.
	ErrSuspendDisposalOwnerLive = errors.New("suspend residue disposal owner live")
)

// SuspendResidueDisposalCommand is the CP's command to dispose of the residue
// of one R4 suspend. It embeds the held owner_lost observation it was admitted
// on: the helper keeps no observation and compares the residue with it. A
// held observation is final (S2), so the command does not expire; the grant
// gives freshness.
type SuspendResidueDisposalCommand struct {
	Version     int                        `json:"version"`
	OperationID string                     `json:"operation_id"`
	Observation SuspendRecoveryObservation `json:"observation"`
	IssuedAt    time.Time                  `json:"issued_at"`
}

// Suspend is the suspend command the disposal settles.
func (c SuspendResidueDisposalCommand) Suspend() SuspendCommand { return c.Observation.Probe.Suspend }

func (c SuspendResidueDisposalCommand) Valid() bool {
	o := c.Observation
	if c.Version != 1 || !operationPattern.MatchString(c.OperationID) || !o.ValidFor(o.Probe) || o.Class != SuspendResidueOwnerLost {
		return false
	}
	if !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(o.ObservedAt) {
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

func (c SuspendResidueDisposalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-suspend-residue-disposal/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// SuspendResidueDisposalResult is the helper's durable receipt of one
// disposal, written as <suspend>.suspend-failed.json. Removed is the observed
// residue, every object of which is now absent.
type SuspendResidueDisposalResult struct {
	Version       int                           `json:"version"`
	Command       SuspendResidueDisposalCommand `json:"command"`
	CommandSHA256 string                        `json:"command_sha256"`
	Removed       []SuspendResidueObject        `json:"removed"`
	CompletedAt   time.Time                     `json:"completed_at"`
}

func (r SuspendResidueDisposalResult) ValidFor(c SuspendResidueDisposalCommand) bool {
	if r.Version != 1 || !c.Valid() || r.CommandSHA256 != c.SHA256() || r.Command.SHA256() != r.CommandSHA256 {
		return false
	}
	if r.Removed == nil || !sameSuspendResidue(r.Removed, c.Observation.Residue) {
		return false
	}
	return checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt)
}

// SHA256 is the receipt's digest, which the CP's hold release cites.
func (r SuspendResidueDisposalResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-suspend-residue-disposed/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// DisposeSuspendResidueReceipt disposes of the residue of one R4 suspend and
// returns its receipt with the replay marker (CKP-100).
func (f *PersistentFleet) DisposeSuspendResidueReceipt(ctx context.Context, c SuspendResidueDisposalCommand) (ExecutedReceipt[SuspendResidueDisposalResult], error) {
	return f.disposeSuspendResidueReceipt(ctx, c, nil)
}

func (f *PersistentFleet) disposeSuspendResidueReceipt(ctx context.Context, c SuspendResidueDisposalCommand, hook func(string) error) (ExecutedReceipt[SuspendResidueDisposalResult], error) {
	var z ExecutedReceipt[SuspendResidueDisposalResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	m, call, done, err := f.suspendRecoveryManager(ctx, c.Suspend().Source)
	if err != nil {
		return z, err
	}
	defer done()
	return m.disposeSuspendResidueReceipt(call, c, hook)
}

// LookupSuspendResidueDisposal answers from the journal alone: the receipt
// when there is one, and whether this command's intent exists without one
// (intent_without_result).
func (f *PersistentFleet) LookupSuspendResidueDisposal(ctx context.Context, c SuspendResidueDisposalCommand) (SuspendResidueDisposalResult, bool, bool, error) {
	var z SuspendResidueDisposalResult
	if !c.Valid() {
		return z, false, false, ErrInvalid
	}
	m, call, done, err := f.suspendRecoveryManager(ctx, c.Suspend().Source)
	if err != nil {
		return z, false, false, err
	}
	defer done()
	return m.LookupSuspendResidueDisposal(call, c)
}

func (m *PersistentManager) LookupSuspendResidueDisposal(ctx context.Context, c SuspendResidueDisposalCommand) (SuspendResidueDisposalResult, bool, bool, error) {
	var z SuspendResidueDisposalResult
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
	if r, ok := g.suspendFailed[id]; ok {
		if r.Command.SHA256() != c.SHA256() {
			return z, false, false, ErrProfileConflict
		}
		return r, true, true, nil
	}
	if old, ok := g.suspendDisposals[id]; ok {
		if old.SHA256() != c.SHA256() {
			return z, false, false, ErrProfileConflict
		}
		return z, false, true, nil
	}
	return z, false, false, nil
}

// disposeSuspendResidueReceipt is the helper action. hook, in tests, fails or
// acts at a named boundary: "classified", "intent_written", "removed:<name>",
// "residue_removed", "before_receipt".
func (m *PersistentManager) disposeSuspendResidueReceipt(ctx context.Context, c SuspendResidueDisposalCommand, hook func(string) error) (ExecutedReceipt[SuspendResidueDisposalResult], error) {
	var z ExecutedReceipt[SuspendResidueDisposalResult]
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
	// SEC-90 slice 3 (rv989b): the projection is read below the journal
	// descriptor the intent and the receipt are then written below.
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return z, err
	}
	defer j.Close()
	g, err := readCheckpointAccountingProjectionJ(ctx, j, m.p)
	if err != nil {
		return z, err
	}
	// The receipt answers for itself.
	if r, ok := g.suspendFailed[id]; ok {
		if r.Command.SHA256() != c.SHA256() {
			return z, ErrProfileConflict
		}
		return replayedReceipt(r), nil
	}
	if _, ok := g.suspendAborted[id]; ok {
		// An abort settled this suspend back to running.
		return z, ErrProfileConflict
	}
	existing, replay := g.suspendDisposals[id]
	if replay && existing.SHA256() != c.SHA256() {
		return z, ErrProfileConflict
	}
	if intent, ok := g.suspends[id]; !ok || intent.SHA256() != s.SHA256() {
		return z, ErrRecoveryRequired
	}
	// Re-classify under the manager lock, live half first. A session that is
	// the exact live source is R0/R1 and goes to the abort; a session that is
	// not this suspend's source is unaccountable.
	var owner suspendResidueOwner
	jailfd := -1
	if m.session != nil {
		live, ok := m.session.(suspendResidueLive)
		if !ok || m.active.State != "suspending" || m.active.OperationID != s.Source.StartOperationID || m.active.CommandSHA256 != s.Source.StartCommandSHA256 {
			return z, ErrSuspendDisposalStale
		}
		owner, _, jailfd = live.observeSuspendResidueOwner(ctx)
		if owner.Session && !owner.PIDFDReadable && owner.IdentityEqual {
			return z, ErrSuspendDisposalOwnerLive
		}
	} else {
		// No session: the helper restarted. The dead owner's jail is opened
		// beneath the workspace by fixed names and bound to its prepared
		// ownership record; a jail that no longer exists holds no outputs.
		fd, closeJail, e := openSuspendSourceJail(m.p, s)
		if e != nil {
			return z, e
		}
		defer closeJail()
		jailfd = fd
	}
	if err = ctx.Err(); err != nil {
		return z, err
	}
	facts, err := observeSuspendResidueDurableIn(ctx, j, m.p, s, jailfd)
	if err != nil {
		return z, err
	}
	facts.Owner = owner
	// A publication trace stops the disposal before it writes or removes
	// anything: R2 goes to the CKP-10 operator disposal (Q4).
	if facts.Store.Any() {
		return z, ErrSuspendDisposalPublicationTraced
	}
	if facts.Foreign {
		return z, ErrSuspendDisposalStale
	}
	class, residue, err := classifySuspendResidue(facts)
	if err != nil {
		return z, ErrSuspendDisposalStale
	}
	if class != SuspendResidueOwnerLost {
		return z, ErrSuspendDisposalStale
	}
	if replay {
		// An earlier attempt of this intent may have removed part of it.
		if !suspendResidueSubset(residue, o.Residue) {
			return z, ErrSuspendDisposalStale
		}
	} else if !sameSuspendResidue(residue, o.Residue) {
		return z, ErrSuspendDisposalStale
	}
	if err = receiptHook(hook, "classified"); err != nil {
		return z, err
	}
	if err = ctx.Err(); err != nil {
		return z, err
	}
	// The durable intent before the first unlink.
	// The journal the projection was read from, opened once beneath the
	// pinned workspace, is checked as a trusted journal on its descriptors,
	// and the intent and the receipt are created O_EXCL|O_NOFOLLOW below
	// it and made durable through it (SEC-90).
	journal, err := j.trusted()
	if err != nil {
		return z, err
	}
	if err = receiptHook(hook, "journal_opened"); err != nil {
		return z, err
	}
	if !replay {
		if err = writeExclusiveAt(journal, id+suspendDisposeIntentSuffix, c); err != nil {
			return z, err
		}
	}
	if err = receiptHook(hook, "intent_written"); err != nil {
		return z, err
	}
	// Every RAM copy goes by identity. A missing object is accepted only
	// under an intent an earlier attempt wrote.
	if err = removeSuspendResidue(m.p, s, jailfd, o.Residue, replay, func(name string) error { return receiptHook(hook, "removed:"+name) }); err != nil {
		if errors.Is(err, ErrSuspendAbortObservationStale) {
			return z, ErrSuspendDisposalStale
		}
		return z, err
	}
	if err = receiptHook(hook, "residue_removed"); err != nil {
		return z, err
	}
	// Under the manager lock nothing here publishes; a trace now is a
	// foreign writer. No receipt.
	trace, err := suspendPublicationTrace(ctx, m.p, s.CheckpointID)
	if err != nil {
		return z, err
	}
	if trace.Any() {
		return z, ErrSuspendDisposalPublicationTraced
	}
	completed, err := receiptCompletionTime(ctx, time.Time{})
	if err != nil {
		return z, err
	}
	r := SuspendResidueDisposalResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Removed: append([]SuspendResidueObject{}, o.Residue...), CompletedAt: completed}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = receiptHook(hook, "before_receipt"); err != nil {
		return z, err
	}
	if err = writeExclusiveAt(journal, id+suspendFailedSuffix, r); err != nil {
		return z, err
	}
	m.suspendFailure = nil
	return freshReceipt(r), nil
}

// settledSuspendSuffixes are the journal suffixes of a settled suspend.
var settledSuspendSuffixes = []string{suspendIntentSuffix, suspendAbortIntentSuffix, suspendAbortReceiptSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix}

// settledSuspendNameSets groups journal names by suspend operation and
// suffix. It reports false for any name that is not a settled suspend record
// of a valid operation ID.
func settledSuspendNameSets(names []string) (map[string]map[string]bool, bool) {
	sets := map[string]map[string]bool{}
	for _, name := range names {
		matched := false
		for _, suffix := range settledSuspendSuffixes {
			if id, ok := strings.CutSuffix(name, suffix); ok && operationPattern.MatchString(id) {
				if sets[id] == nil {
					sets[id] = map[string]bool{}
				}
				sets[id][suffix] = true
				matched = true
				break
			}
		}
		if !matched {
			return nil, false
		}
	}
	return sets, true
}

// Kinds of a settled suspend's name set.
const (
	settledSuspendAborted = "aborted"
	settledSuspendFailed  = "failed"
)

// settledSuspendShape names the settled shape of one suspend's journal names:
// "aborted" for exactly intent, abort intent and abort receipt (S3);
// "failed" for exactly intent, disposal intent and disposal receipt, with or
// without an abort intent that a helper crash left without its receipt (S5b);
// "" for anything else.
func settledSuspendShape(set map[string]bool) string {
	has := func(suffixes ...string) bool {
		if len(set) != len(suffixes) {
			return false
		}
		for _, s := range suffixes {
			if !set[s] {
				return false
			}
		}
		return true
	}
	switch {
	case has(suspendIntentSuffix, suspendAbortIntentSuffix, suspendAbortReceiptSuffix):
		return settledSuspendAborted
	case has(suspendIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix), has(suspendIntentSuffix, suspendAbortIntentSuffix, suspendDisposeIntentSuffix, suspendFailedSuffix):
		return settledSuspendFailed
	}
	return ""
}

// settledSuspendJournalKinds reports whether every record in the journal
// directory dir (an open descriptor; every record is read below it, SEC-90)
// belongs to a
// settled suspend, each record strictly decoded and bound to the others, and
// how many suspends are settled as aborted and as failed. A settled abort's
// owner is an ordinary owner again; a settled failure's owner is a dead owner
// whose only way out of service is the delete (owner decision Q6), so only the
// retirement paths (dead-owner retirement and delete) accept it.
func settledSuspendJournalKinds(dir *os.File, names []string) (aborted, failed int, ok bool) {
	sets, ok := settledSuspendNameSets(names)
	if !ok || len(sets) == 0 {
		return 0, 0, false
	}
	read := func(name string, out any) bool {
		raw, err := readJournalAt(dir, name, true)
		return err == nil && decode(raw, out) == nil
	}
	for id, set := range sets {
		var intent SuspendCommand
		if !read(id+suspendIntentSuffix, &intent) || !intent.Valid() || intent.Source.SuspendOperationID != id {
			return 0, 0, false
		}
		if set[suspendAbortIntentSuffix] {
			var abort SuspendAbortCommand
			if !read(id+suspendAbortIntentSuffix, &abort) || abort.Suspend().SHA256() != intent.SHA256() {
				return 0, 0, false
			}
			if set[suspendAbortReceiptSuffix] {
				var receipt SuspendAbortResult
				if !read(id+suspendAbortReceiptSuffix, &receipt) || !receipt.ValidFor(abort) {
					return 0, 0, false
				}
			}
		}
		switch settledSuspendShape(set) {
		case settledSuspendAborted:
			aborted++
		case settledSuspendFailed:
			var disposal SuspendResidueDisposalCommand
			var receipt SuspendResidueDisposalResult
			if !read(id+suspendDisposeIntentSuffix, &disposal) || !read(id+suspendFailedSuffix, &receipt) || disposal.Suspend().SHA256() != intent.SHA256() || !receipt.ValidFor(disposal) {
				return 0, 0, false
			}
			failed++
		default:
			return 0, 0, false
		}
	}
	// One directory barrier for every record read above: the names that
	// lift the fence are durable.
	if syncJournalDir(dir) != nil {
		return 0, 0, false
	}
	return aborted, failed, true
}
