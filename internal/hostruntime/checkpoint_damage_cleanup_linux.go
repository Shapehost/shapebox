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
	var result checkpoint.DamageDiagnosis
	err := f.withKnownCleanupDamageTarget(ctx, t, nil, func(call context.Context, p Profile, j *checkpointJournal) error {
		var err error
		result, err = readCleanupDamageLocked(call, p, j, t, nil, observe)
		return err
	})
	return result, err
}

func readCleanupDamageLocked(call context.Context, p Profile, j *checkpointJournal, t CleanupDamageTarget, hold *cleanupHold, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (checkpoint.DamageDiagnosis, error) {
	current, err := observe(call, p)
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	manifest := t.Suspended.Manifest
	if !ColdCompatibilityMatches(manifest.Compatibility, current) {
		return checkpoint.DamageDiagnosis{}, ErrRecoveryRequired
	}
	root, data, err := observeDamageSourcePair(call, p, manifest)
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	reader, err := checkpoint.OpenReader(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	defer reader.Close()
	d, err := reader.InspectCleanupDamage(call, manifest, t.Suspended.SourceExit, root, data)
	if err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	if err = cleanupDamageCurrent(call, p, j, t, hold, nil); err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	if err = call.Err(); err != nil {
		return checkpoint.DamageDiagnosis{}, err
	}
	return d, nil
}

func (f *PersistentFleet) withKnownCleanupDamageTarget(ctx context.Context, t CleanupDamageTarget, held *cleanupHold, visit func(context.Context, Profile, *checkpointJournal) error) error {
	return f.withCleanupDamageTarget(ctx, t, func(call context.Context, p Profile, j *checkpointJournal) error {
		if err := cleanupDamageCurrent(call, p, j, t, held, nil); err != nil {
			return err
		}
		return visit(call, p, j)
	})
}

// The visitor holds the workspace lock and must verify the publication
// and deletion records with cleanupDamageCurrent before using the target.
func (f *PersistentFleet) withCleanupDamageTarget(ctx context.Context, t CleanupDamageTarget, visit func(context.Context, Profile, *checkpointJournal) error) error {
	if ctx == nil || !t.Valid() {
		return ErrInvalid
	}
	ctx = checkpoint.ReadOnlyContext(ctx)
	c := t.Cleanup
	f.mu.Lock()
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return err
	}
	source, ok := entries[c.StartOperationID]
	if !ok || source.CommandSHA256 != c.StartCommandSHA256 || source.Owner != c.DiskOwnerOperationID {
		f.mu.Unlock()
		return ErrProfileConflict
	}
	// No pending or historical alias is entitled to use this direct-delete path.
	for id, entry := range entries {
		if entry.Owner == source.Owner && id != c.StartOperationID {
			f.mu.Unlock()
			return ErrRecoveryRequired
		}
	}
	m := f.borrowCheckpointSourceLocked(source)
	call, done, err := f.beginRecoveryObservationLocked(ctx, source.Owner)
	f.mu.Unlock()
	if err != nil {
		return err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if profileHash(m.p) != c.ProfileSHA256 || m.session != nil && m.active.OperationID != c.StartOperationID {
		return ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return err
	}
	if err = execRetirementLifecycleFence(m.p.Workspace); err != nil {
		return err
	}
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	if !m.cleanupLockMatches(j) {
		return ErrRecoveryRequired
	}
	return visit(call, m.p, j)
}

func cleanupDamageCurrent(ctx context.Context, p Profile, j *checkpointJournal, t CleanupDamageTarget, hold *cleanupHold, want *cleanupReportRecord) error {
	root, err := j.root.Stat()
	current, statErr := os.Lstat(p.Workspace)
	if err != nil || statErr != nil || !os.SameFile(root, current) || j.dir == nil || sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return ErrRecoveryRequired
	}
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
	dir, err := openPrivateJournalBeneath(j.root, "checkpoint-deletions")
	if os.IsNotExist(err) && hold == nil && want == nil {
		return nil
	}
	if err != nil {
		return ErrRecoveryRequired
	}
	defer dir.Close()
	before, err := journalStat(dir)
	if err != nil {
		return ErrRecoveryRequired
	}
	names, err = listJournalAt(dir, cleanupReportLimit+3)
	if err != nil || len(names) == 0 || len(names) > cleanupReportLimit+2 {
		return ErrRecoveryRequired
	}
	next := make(map[string]string)
	samples := make(map[string]cleanupSample)
	held := false
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := lstatJournalAt(dir, name)
		if err != nil || st.Mode&07777 != 0600 {
			return ErrRecoveryRequired
		}
		raw, err := readCheckpointCleanupDataAt(dir, name)
		if err != nil {
			return ErrRecoveryRequired
		}
		after, err := lstatJournalAt(dir, name)
		if err != nil || st.Dev != after.Dev || st.Ino != after.Ino || st.Ctim != after.Ctim || st.Mtim != after.Mtim {
			return ErrRecoveryRequired
		}
		switch name {
		case "intent.json":
			var prior CheckpointCleanupCommand
			if decode(raw, &prior) != nil || prior.SHA256() != t.Cleanup.SHA256() {
				return ErrRecoveryRequired
			}
		case cleanupHoldName:
			got, err := decodeCleanupHold(raw, t)
			if hold == nil || err != nil || got != *hold {
				return ErrRecoveryRequired
			}
			held = true
		default:
			if hold == nil || addCleanupReport(next, samples, name, raw, t, want) != nil {
				return ErrRecoveryRequired
			}
		}
	}
	if held != (hold != nil) {
		return ErrRecoveryRequired
	}
	if hold != nil {
		for _, sample := range samples {
			if prev := sample.PreviousChallenge; prev != "" && !samples[prev].allows(sample.IssuedAt) {
				return ErrRecoveryRequired
			}
		}
		tip, err := cleanupReportTip(hold.Challenge, next)
		if err != nil || want != nil && (tip != want.challenge || want.raw == nil) {
			return ErrRecoveryRequired
		}
	}
	if want != nil && want.continuing {
		last := samples[want.challenge]
		if len(next) >= cleanupReportLimit || !last.retryable || !want.issued.IsZero() && !last.allows(want.issued) {
			return ErrRecoveryRequired
		}
	}
	if err = syncJournalDir(dir); err != nil {
		return err
	}
	end, err := journalStat(dir)
	if err != nil || before.Ctim != end.Ctim || before.Mtim != end.Mtim || sameJournalEntry(j.root, "checkpoint-deletions", dir) != nil {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}
