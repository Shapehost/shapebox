package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CKP-10 slice S2 (docs/design/checkpoint-damaged-recovery.md §2.2): the
// damage fence, the abort equivalent for a checkpoint whose refusal probe got
// no helper observation and whose read-only diagnosis (S1) found damage.
//
// The control plane embeds the latest accepted diagnosis in the command. The
// helper re-runs the diagnosis under the owner's lifecycle lock, requires
// exactly the same observations (everything but the time), proves the resume
// was never claimed or launched, and publishes
// persistent-checkpoints/<resume>.damage-fenced.json. From then on no Resume,
// abort, cold recovery, transition or other legacy mutation of this owner is
// admitted (readCheckpointProjectionBound, the resume claim and the
// transition launch fence refuse), and a REV_S3 or S1 helper refuses the
// unknown name, failing closed on downgrade. The fence removes nothing,
// releases nothing and authorizes nothing: cold restart (S3), typed
// collection (S4) and operator disposal (S5) build on it.
//
// S2 fences only the resume_preclaim trigger, the only trigger with a
// diagnosis; the superseded triggers (historical collection, transition
// drain) and cleanup come with S4.

const checkpointDamageFenceSuffix = ".damage-fenced.json"

// CheckpointDamageFenceMaxBytes bounds a fence command and its receipt: the
// receipt carries two diagnoses (the accepted one and the re-run).
const CheckpointDamageFenceMaxBytes = 192 << 10

func checkpointDamageFenceBounded(v any) bool {
	b, e := json.Marshal(v)
	return e == nil && len(b) <= CheckpointDamageFenceMaxBytes
}

// CheckpointDamageFenceCommand is CheckpointDamageFenceCommand v1.
type CheckpointDamageFenceCommand struct {
	Version     int                         `json:"version"`
	OperationID string                      `json:"operation_id"`
	Observation CheckpointDamageObservation `json:"observation"`
	IssuedAt    time.Time                   `json:"issued_at"`
}

// Resume is the pre-claim resume the fence cancels.
func (c CheckpointDamageFenceCommand) Resume() ResumeCommand { return c.Observation.Probe.Resume }

func (c CheckpointDamageFenceCommand) Valid() bool {
	r := c.Resume()
	s := r.Manifest.Source
	return c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.OperationID != r.Identity.OperationID && c.OperationID != s.StartOperationID && c.OperationID != s.SuspendOperationID && c.OperationID != s.DiskOwnerOperationID &&
		c.Observation.Probe.Trigger == checkpoint.DamageTriggerResumePreclaim && c.Observation.ValidFor(c.Observation.Probe) && checkpoint.DamageFenceable(c.Observation.Diagnosis) &&
		checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Observation.Diagnosis.ObservedAt) && checkpointDamageFenceBounded(c)
}

func (c CheckpointDamageFenceCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointDamageFenceHash("agents-cloud/checkpoint-damage-fence-command/v1", c)
}

func checkpointDamageFenceHash(domain string, v any) string {
	if !checkpointDamageFenceBounded(v) {
		return ""
	}
	b, _ := json.Marshal(v)
	h := sha256.Sum256(append([]byte(domain+"\x00"), b...))
	return hex.EncodeToString(h[:])
}

// CheckpointDamageFenceResult is the helper's durable fence receipt. Its
// Diagnosis is the re-run taken under the lifecycle lock.
type CheckpointDamageFenceResult struct {
	Version       int                          `json:"version"`
	Command       CheckpointDamageFenceCommand `json:"command"`
	CommandSHA256 string                       `json:"command_sha256"`
	Diagnosis     checkpoint.DamageDiagnosis   `json:"diagnosis"`
	CompletedAt   time.Time                    `json:"completed_at"`
}

func (r CheckpointDamageFenceResult) ValidFor(c CheckpointDamageFenceCommand) bool {
	sha := c.SHA256()
	return sha != "" && r.Version == 1 && r.Command.SHA256() == sha && r.CommandSHA256 == sha &&
		checkpoint.DamagePreclaimOwnership(r.Diagnosis) && checkpoint.SameDamageObservations(r.Diagnosis, c.Observation.Diagnosis) && checkpointTime(r.Diagnosis.ObservedAt) && !r.Diagnosis.ObservedAt.Before(c.IssuedAt) &&
		checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Diagnosis.ObservedAt) && checkpointDamageFenceBounded(r)
}

// SHA256 is the receipt's digest.
func (r CheckpointDamageFenceResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointDamageFenceHash("agents-cloud/checkpoint-damage-fence-result/v1", r)
}

// checkpointDamageFenced reports whether any durable damage fence of the
// projection names suspend (the fenced capture).
func (g checkpointProjection) checkpointDamageFenced(suspend string) bool {
	for _, r := range g.damageFenced {
		if r.Command.Resume().Manifest.Source.SuspendOperationID == suspend {
			return true
		}
	}
	return false
}

// checkpointDamageFenceAdmissible is §2.2 step 3 for a current checkpoint:
// the resume is pre-claim (no resume record, no abort, no launch marker, no
// deletion in progress), and the capture's ownership is source_exited
// revision 1 with no resume. When the projection could read the capture's
// ownership metadata it checks the record; when the damage admission
// tolerated it (CKP-117), the re-run diagnosis must observe an intact
// ownership journal in that phase (checked by the caller).
func checkpointDamageFenceAdmissible(p Profile, c ResumeCommand, g checkpointProjection) (SuspendResult, error) {
	var zero SuspendResult
	id, suspend := c.Identity.OperationID, c.Manifest.Source.SuspendOperationID
	s, ok := g.suspended[suspend]
	if !ok || s.Manifest.SHA256() != c.ManifestSHA256 || s.Manifest.CheckpointID != c.Manifest.CheckpointID {
		return zero, ErrRecoveryRequired
	}
	if _, ok := g.resumes[id]; ok {
		return zero, ErrRecoveryRequired
	}
	for _, r := range g.resumes {
		if r.Manifest.Source.SuspendOperationID == suspend {
			return zero, ErrRecoveryRequired
		}
	}
	if _, ok := g.aborts[id]; ok {
		return zero, ErrRecoveryRequired
	}
	if _, ok := g.aborted[id]; ok {
		return zero, ErrRecoveryRequired
	}
	if _, ok := g.coldClaims[id]; ok {
		return zero, ErrRecoveryRequired
	}
	if owner, ok := g.owners[suspend]; ok {
		if owner.Phase != "source_exited" || owner.Revision != 1 || owner.Resume != nil || owner.Runtime != nil || owner.ResumeExit != nil || owner.SourceExit == nil || *owner.SourceExit != s.SourceExit {
			return zero, ErrRecoveryRequired
		}
	} else if g.damaged != suspend {
		return zero, ErrRecoveryRequired
	}
	if err := checkpointUnlaunchedAbsent(p.Workspace, id); err != nil {
		return zero, err
	}
	if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-deletions")); !os.IsNotExist(err) {
		return zero, ErrRecoveryRequired
	}
	return s, nil
}

// diagnoseCheckpointDamage is the read-only diagnosis the probe and the fence
// share: the source pair, then the store, under checkpoint.ReadOnlyContext.
func diagnoseCheckpointDamage(ctx context.Context, p Profile, m checkpoint.Manifest, trigger string) (checkpoint.DamageDiagnosis, error) {
	ctx = checkpoint.ReadOnlyContext(ctx)
	root, data, err := observeDamageSourcePair(ctx, p, m)
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	store, err := checkpoint.OpenReader(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	defer store.Close()
	return store.DiagnoseDamage(ctx, m, trigger, root, data)
}

// FenceCheckpointDamageReceipt runs the fence with its replay marker
// (CKP-100) through the damage admission (CKP-117): the fenced capture's own
// publication metadata is often the damage, and a fence that needed it to
// read could never fence a manifest, missing-entry, foreign-name or
// substituted-directory checkpoint, whose machine would then stay held with
// no path.
func (f *PersistentFleet) FenceCheckpointDamageReceipt(ctx context.Context, c CheckpointDamageFenceCommand) (ExecutedReceipt[CheckpointDamageFenceResult], error) {
	return f.fenceCheckpointDamageReceipt(ctx, c, CurrentCheckpointCompatibility, nil)
}

func (f *PersistentFleet) fenceCheckpointDamageReceipt(ctx context.Context, c CheckpointDamageFenceCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error), hook func(string) error) (ExecutedReceipt[CheckpointDamageFenceResult], error) {
	var z ExecutedReceipt[CheckpointDamageFenceResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	m, done, call, err := f.checkpointDamageProbeManager(ctx, c.Resume())
	if err != nil {
		return z, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.fenceCheckpointDamageReceipt(call, c, observe, hook)
}

// LookupCheckpointDamageFence returns this helper's durable fence receipt for
// exactly c, if any (the CKP-100 lost-response lookup).
func (f *PersistentFleet) LookupCheckpointDamageFence(ctx context.Context, c CheckpointDamageFenceCommand) (CheckpointDamageFenceResult, bool, error) {
	var z CheckpointDamageFenceResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, call, err := f.checkpointDamageProbeManager(ctx, c.Resume())
	if err != nil {
		return z, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.lookupCheckpointDamageFence(call, c)
}

func (m *PersistentManager) lookupCheckpointDamageFence(ctx context.Context, c CheckpointDamageFenceCommand) (CheckpointDamageFenceResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointDamageFenceResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	if err := m.checkpointAbortLock(ctx); err != nil {
		return z, false, err
	}
	g, err := readCheckpointDamageProjection(ctx, m.p, c.Resume())
	if err != nil {
		return z, false, err
	}
	old, ok := g.damageFenced[c.Resume().Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !old.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	return old, true, nil
}

func (m *PersistentManager) fenceCheckpointDamageReceipt(ctx context.Context, c CheckpointDamageFenceCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error), hook func(string) error) (ExecutedReceipt[CheckpointDamageFenceResult], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z ExecutedReceipt[CheckpointDamageFenceResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	resume := c.Resume()
	if !resume.Valid() || resume.ProfileSHA256 != profileHash(m.p) {
		return z, ErrRecoveryRequired
	}
	if err := m.checkpointAbortLock(ctx); err != nil {
		return z, err
	}
	// SEC-90 slice 3: the projection is read below the journal the fence
	// receipt is then written below.
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return z, err
	}
	defer j.Close()
	g, err := readCheckpointDamageProjectionIn(ctx, j, m.p, resume)
	if err != nil {
		return z, err
	}
	id := resume.Identity.OperationID
	if old, ok := g.damageFenced[id]; ok {
		if !old.ValidFor(c) {
			return z, ErrProfileConflict
		}
		// CKP-100: this call ran nothing; the receipt is this helper's own
		// durable fence for the same command.
		return replayedReceipt(old), nil
	}
	// One fence per owner: another fenced capture of this owner already
	// stops every mutation the new one would.
	if len(g.damageFenced) != 0 {
		return z, ErrRecoveryRequired
	}
	if m.session != nil && m.active.OperationID != resume.Manifest.Source.StartOperationID {
		return z, ErrRecoveryRequired
	}
	if _, err = checkpointDamageFenceAdmissible(m.p, resume, g); err != nil {
		return z, err
	}
	// Q6: no old-boot fence or recovery. The fence binds the boot the
	// checkpoint was captured on.
	current, err := observe(ctx, m.p)
	if err != nil {
		return z, err
	}
	source := resume.Manifest.Compatibility
	if current.HostBootID != source.HostBootID || current.HostID != source.HostID || current.Architecture != source.Architecture {
		return z, ErrRecoveryRequired
	}
	// §2.2 steps 1 and 2: the same diagnosis, re-run under the lock.
	d, err := diagnoseCheckpointDamage(ctx, m.p, resume.Manifest, checkpoint.DamageTriggerResumePreclaim)
	if err != nil {
		return z, err
	}
	if !checkpoint.SameDamageObservations(d, c.Observation.Diagnosis) || d.ObservedAt.Before(c.IssuedAt) {
		return z, ErrRecoveryRequired
	}
	// The re-run observed an intact ownership journal (a fenceable class
	// never has a damaged one) in exactly the pre-claim phase.
	if !checkpoint.DamagePreclaimOwnership(d) {
		return z, ErrRecoveryRequired
	}
	if err = ctx.Err(); err != nil {
		return z, err
	}
	if err = receiptHook(hook, "before_completion_time"); err != nil {
		return z, err
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt.
	completed, err := receiptCompletionTime(ctx, time.Time{})
	if err != nil {
		return z, err
	}
	r := CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: d, CompletedAt: completed}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = receiptHook(hook, "completion_stamped"); err != nil {
		return z, err
	}
	if err = j.write(id+checkpointDamageFenceSuffix, r); err != nil {
		return z, err
	}
	if err = receiptHook(hook, "receipt_published"); err != nil {
		return z, err
	}
	return freshReceipt(r), nil
}
