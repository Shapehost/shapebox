//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Never enter CleanupCheckpoint to diagnose a failed delete. That path
// can stop a session, write intent and retire the publication.
func (f *PersistentFleet) inspectCleanupDamage(ctx context.Context, t CleanupDamageTarget, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (checkpoint.DamageDiagnosis, error) {
	var zero checkpoint.DamageDiagnosis
	if ctx == nil || observe == nil || !t.Valid() {
		return zero, ErrInvalid
	}
	ctx = checkpoint.ReadOnlyContext(ctx)
	c := t.Cleanup
	f.mu.Lock()
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	source, ok := entries[c.StartOperationID]
	if !ok || source.CommandSHA256 != c.StartCommandSHA256 || source.Owner != c.DiskOwnerOperationID {
		f.mu.Unlock()
		return zero, ErrProfileConflict
	}
	// No pending or historical alias is entitled to use this direct-delete path.
	for id, entry := range entries {
		if entry.Owner == source.Owner && id != c.StartOperationID {
			f.mu.Unlock()
			return zero, ErrRecoveryRequired
		}
	}
	m := f.borrowCheckpointSourceLocked(source)
	call, done, err := f.beginRecoveryObservationLocked(ctx, source.Owner)
	f.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if profileHash(m.p) != c.ProfileSHA256 || m.session != nil && m.active.OperationID != c.StartOperationID {
		return zero, ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return zero, err
	}
	if err = execRetirementLifecycleFence(m.p.Workspace); err != nil {
		return zero, err
	}
	if err = cleanupDamageCurrent(call, m.p, t); err != nil {
		return zero, err
	}
	current, err := observe(call, m.p)
	if err != nil {
		return zero, err
	}
	manifest := t.Suspended.Manifest
	if !ColdCompatibilityMatches(manifest.Compatibility, current) {
		return zero, ErrRecoveryRequired
	}
	root, data, err := observeDamageSourcePair(call, m.p, manifest)
	if err != nil {
		return zero, err
	}
	reader, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer reader.Close()
	d, err := reader.InspectCleanupDamage(call, manifest, t.Suspended.SourceExit, root, data)
	if err != nil {
		return zero, err
	}
	if err = cleanupDamageCurrent(call, m.p, t); err != nil {
		return zero, err
	}
	if err = call.Err(); err != nil {
		return zero, err
	}
	return d, nil
}

func cleanupDamageCurrent(ctx context.Context, p Profile, t CleanupDamageTarget) error {
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	if err = retiredRoutesAbsent(p.Workspace); err != nil {
		return err
	}
	// This first direct delete admits exactly the original suspend intent
	// and its receipt. No other activity can account for an active hold.
	names, err := j.names(2)
	if err != nil || len(names) != 2 {
		return ErrRecoveryRequired
	}
	s := t.Suspended
	g, err := readDamagePublicationIn(ctx, j, p, s.Manifest, s.Manifest.SHA256())
	if err != nil {
		return err
	}
	suspend := s.Manifest.Source.SuspendOperationID
	// A damaged manifest or journal sets the conservative accounting hold.
	// Keep that hold intact. Only the diagnostic read may proceed here.
	if g.active && g.damaged != suspend || !checkpointCleanupAuthorityMatches(t.Cleanup, profileHash(p), g) || len(g.resumes) != 0 || len(g.damageFenced) != 0 || g.damageClaim != nil || g.damageSourceActive ||
		snapshotHash(g.suspended[suspend]) != snapshotHash(s) {
		return ErrRecoveryRequired
	}
	if _, found, err := checkpointCleanupCompleted(p, g); err != nil || found {
		return ErrRecoveryRequired
	}
	dir := filepath.Join(p.Workspace, "checkpoint-deletions")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	}
	raw, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	var prior CheckpointCleanupCommand
	if err != nil || decode(raw, &prior) != nil || prior.SHA256() != t.Cleanup.SHA256() {
		return ErrRecoveryRequired
	}
	return nil
}
