package hostruntime

import (
	"context"
	"path/filepath"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// CKP-10 slice S1 (docs/design/checkpoint-damaged-recovery.md §2.1): the
// read-only damage probe. The control plane issues a challenge for one
// resume whose refusal probe produced no observation; the helper diagnoses
// the resume's checkpoint and the source owner's retained disks under the
// lifecycle lock and answers with a CheckpointDamageDiagnosis. The probe
// authorizes nothing: no claim, launch, removal, fence or release. S1
// admits only the resume_preclaim trigger; the other triggers bind other
// commands and come with the slices that act on them.

// CheckpointDamageProbeWindow bounds a damage probe challenge and its grant.
const CheckpointDamageProbeWindow = 30 * time.Second

// CheckpointDamageProbe is the control plane's challenge.
type CheckpointDamageProbe struct {
	Version     int           `json:"version"`
	ChallengeID string        `json:"challenge_id"`
	Trigger     string        `json:"trigger"`
	Resume      ResumeCommand `json:"resume"`
	IssuedAt    time.Time     `json:"issued_at"`
	ExpiresAt   time.Time     `json:"expires_at"`
}

func (q CheckpointDamageProbe) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) && q.Trigger == checkpoint.DamageTriggerResumePreclaim && q.Resume.Valid() && digestPattern.MatchString(q.Resume.MachineCommandSHA256) &&
		checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Resume.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= CheckpointDamageProbeWindow && checkpointPrelaunchBounded(q)
}

func (q CheckpointDamageProbe) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}

func (q CheckpointDamageProbe) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-damage-probe/v1", q)
}

// CheckpointDamageObservation is the helper's answer: the diagnosis of the
// probe's checkpoint, bound to the probe.
type CheckpointDamageObservation struct {
	Version       int                        `json:"version"`
	Probe         CheckpointDamageProbe      `json:"probe"`
	RequestSHA256 string                     `json:"request_sha256"`
	Diagnosis     checkpoint.DamageDiagnosis `json:"diagnosis"`
}

// ValidFor checks the binding to q: the probe digest, the diagnosed
// checkpoint and manifest pin, the trigger, a diagnosis taken inside the
// probe window, and the size bound.
func (o CheckpointDamageObservation) ValidFor(q CheckpointDamageProbe) bool {
	if !q.Valid() {
		return false
	}
	sha := q.SHA256()
	d := o.Diagnosis
	return o.Version == 1 && o.Probe.SHA256() == sha && o.RequestSHA256 == sha && d.Valid() &&
		d.CheckpointID == q.Resume.Manifest.CheckpointID && d.ManifestSHA256 == q.Resume.ManifestSHA256 && d.Trigger == q.Trigger &&
		checkpointTime(d.ObservedAt) && !d.ObservedAt.Before(q.IssuedAt) && d.ObservedAt.Before(q.ExpiresAt) && checkpointPrelaunchBounded(o)
}

// SHA256 is the observation's digest.
func (o CheckpointDamageObservation) SHA256() string {
	if !o.ValidFor(o.Probe) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-damage-observation/v1", o)
}

// ProbeCheckpointDamage answers a damage probe for the owner of q.Resume's
// source. It borrows the owner's manager with the refusal probe's route
// binding, busy set, other-alias exclusion and lifecycle lock, but through
// the damage admission (CKP-117): the probed capture's own publication
// metadata need not read, because that is often the damage being diagnosed.
// It changes nothing: the admission's projection and the manager's
// diagnosis read the store under checkpoint.ReadOnlyContext, so no orphan
// sweep and no store mutation.
func (f *PersistentFleet) ProbeCheckpointDamage(ctx context.Context, q CheckpointDamageProbe) (CheckpointDamageObservation, error) {
	var z CheckpointDamageObservation
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	m, done, call, err := f.checkpointDamageProbeManager(ctx, q.Resume)
	if err != nil {
		return z, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.ProbeCheckpointDamage(call, q)
}

// ProbeCheckpointDamage diagnoses q's checkpoint under the lifecycle lock,
// the lock a Resume claims under, so no claim or retirement runs during it.
func (m *PersistentManager) ProbeCheckpointDamage(ctx context.Context, q CheckpointDamageProbe) (CheckpointDamageObservation, error) {
	ctx = checkpoint.ReadOnlyContext(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointDamageObservation
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	if !q.Resume.Valid() || q.Resume.ProfileSHA256 != profileHash(m.p) {
		return z, ErrRecoveryRequired
	}
	// The same admission as the refusal probe: no running session other
	// than the source's suspended one.
	if err := m.checkpointAbortLock(ctx); err != nil {
		return z, err
	}
	if m.session != nil && m.active.OperationID != q.Resume.Manifest.Source.StartOperationID {
		return z, ErrRecoveryRequired
	}
	manifest := q.Resume.Manifest
	root, data, err := observeDamageSourcePair(ctx, m.p, manifest)
	if err != nil {
		return z, err
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return z, err
	}
	d, err := store.DiagnoseDamage(ctx, manifest, q.Trigger, root, data)
	store.Close()
	if err != nil {
		return z, err
	}
	out := CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: d}
	if ctx.Err() != nil || !out.ValidFor(q) || !q.ValidAt(time.Now().UTC()) {
		return z, ErrRecoveryRequired
	}
	return out, nil
}
