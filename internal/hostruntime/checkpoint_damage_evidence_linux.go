//go:build linux

package hostruntime

import (
	"context"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// inspectDamageEvidence checks one publication without issuing a collection
// command, recording intent or releasing holds. The accepted history ends at
// the command observation. The helper's later rerun is never another vote.
func (f *PersistentFleet) inspectDamageEvidence(ctx context.Context, cmd CheckpointDamageFenceCommand, fenceSHA string,
	history []checkpoint.DamageDiagnosis, policy checkpoint.DamagePolicy,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (checkpoint.DamageEvidence, error) {
	var zero checkpoint.DamageEvidence
	if ctx == nil || observe == nil || !cmd.Valid() || !digestPattern.MatchString(fenceSHA) || !policy.Valid() ||
		len(history) == 0 || history[len(history)-1].SHA256() != cmd.Observation.Diagnosis.SHA256() {
		return zero, ErrInvalid
	}
	resume := cmd.Resume()
	m, done, call, err := f.checkpointDamageProbeManager(checkpoint.ReadOnlyContext(ctx), resume)
	if err != nil {
		return zero, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if profileHash(m.p) != resume.ProfileSHA256 || (m.session != nil && m.active.OperationID != resume.Manifest.Source.StartOperationID) {
		return zero, ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return zero, err
	}
	read := func() (SuspendResult, CheckpointDamageFenceResult, error) {
		s, stored, err := m.readDamageFenceLocked(call, resume, fenceSHA, nil)
		if err != nil {
			return SuspendResult{}, CheckpointDamageFenceResult{}, err
		}
		if !stored.ValidFor(cmd) {
			return SuspendResult{}, CheckpointDamageFenceResult{}, ErrRecoveryRequired
		}
		return s, stored, nil
	}
	suspended, stored, err := read()
	if err != nil {
		return zero, err
	}
	current, err := observe(call, m.p)
	if err != nil {
		return zero, err
	}
	if !ColdCompatibilityMatches(resume.Manifest.Compatibility, current) {
		return zero, ErrRecoveryRequired
	}
	// The store rechecks all publication objects under its own lock.
	// Observe the separate source pair here without hashing the publication twice.
	root, data, err := observeDamageSourcePair(call, m.p, resume.Manifest)
	if err != nil {
		return zero, err
	}
	if root != stored.Diagnosis.SourceRoot || data != stored.Diagnosis.SourceData {
		return zero, ErrRecoveryRequired
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer store.Close()
	evidence, err := store.InspectDamageEvidence(checkpoint.ReadOnlyContext(call), resume.Manifest, suspended.SourceExit, fenceSHA, stored.Diagnosis, history, policy)
	if err != nil {
		return zero, err
	}
	now, _, err := read()
	if err != nil || now.SourceExit != suspended.SourceExit {
		return zero, ErrRecoveryRequired
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	return evidence, nil
}

// Keep the helper challenge and the inspection inside one time budget.
// No product route invokes this adapter.
func (f *PersistentFleet) inspectGrantedDamageEvidence(ctx context.Context, target damageInspectionTarget, fetch fetchDamageInspection, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (checkpoint.DamageEvidence, error) {
	var zero checkpoint.DamageEvidence
	if ctx == nil || observe == nil || f == nil {
		return zero, ErrInvalid
	}
	window, finish := context.WithTimeout(ctx, 30*time.Second)
	defer finish()
	c, g, err := target.requestDamageInspection(window, fetch)
	if err != nil {
		return zero, err
	}
	call, cancel := context.WithDeadline(window, g.Payload.ExpiresAt)
	defer cancel()
	history := make([]checkpoint.DamageDiagnosis, len(c.History))
	for i, o := range c.History {
		history[i] = o.Diagnosis
	}
	out, err := f.inspectDamageEvidence(call, c.Fence.Command, c.Fence.SHA256(), history, c.Policy, observe)
	if err != nil {
		return zero, err
	}
	if err = call.Err(); err != nil {
		return zero, err
	}
	if err = c.VerifyGrant(target.public, target.node, target.generation, c.Challenge, g, time.Now().UTC()); err != nil {
		return zero, err
	}
	if err = call.Err(); err != nil {
		return zero, err
	}
	if !time.Now().Before(g.Payload.ExpiresAt) {
		return zero, executiongrant.ErrInvalid
	}
	return out, nil
}
