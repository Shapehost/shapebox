package checkpoint

import (
	"context"

	"golang.org/x/sys/unix"
)

// DamageEvidence is a read-only observation of the original five publication
// objects. It is neither a collection intent nor a receipt. In particular,
// unreadable objects have no observed digest and cannot prove content.
type DamageEvidence struct {
	CheckpointID     string
	ManifestSHA256   string
	FenceSHA256      string
	DiagnosisSHA256  string
	ProvenanceSHA256 string
	Objects          [5]DamageObjectEvidence
}

type DamageObjectEvidence struct {
	Name     string
	State    string
	Expected ObjectIdentity
	Observed ObjectIdentity
	Errno    int
}

// InspectDamageEvidence checks the publication while the caller holds the
// lifecycle lock and verifies the durable fence and source disks. History is
// the complete accepted control-plane history in chronological order, ending
// with the command observation. The helper's rerun is never another sample.
func (s *Reader) InspectDamageEvidence(ctx context.Context, m Manifest, exit ExitProof, fenceSHA string, fenced DamageDiagnosis, history []DamageDiagnosis, policy DamagePolicy) (DamageEvidence, error) {
	var zero DamageEvidence
	if !storeHash.MatchString(fenceSHA) || !DamageSourceExitMatches(fenced, m, exit) || !DamageEvidenceHistory(fenced, history, policy) {
		return zero, ErrRecoveryRequired
	}
	raw, err := manifestBytes(m)
	if err != nil {
		return zero, err
	}
	var evidence DamageEvidence
	err = s.withLockedNoSweep(ctx, func(root int) error {
		if err := damageEvidenceLinks(root, fenced); err != nil {
			return err
		}
		fresh, err := diagnoseDamageLocked(ctx, root, m, raw)
		if err != nil {
			return err
		}
		fresh.Trigger, fresh.SourceRoot, fresh.SourceData = fenced.Trigger, fenced.SourceRoot, fenced.SourceData
		fresh.Class = DeriveDamageClass(fresh.Objects, fresh.Directory)
		fresh.ObservedAt = fenced.ObservedAt
		if !SameDamageObservations(fresh, fenced) {
			return ErrRecoveryRequired
		}
		prov, ok, err := readProvenance(root, m.CheckpointID, fenced.ManifestSHA256)
		if err != nil || !ok {
			return ErrRecoveryRequired
		}
		if err = verifyDamageSourceExitLocked(ctx, root, m, fenced, exit); err != nil {
			return err
		}
		if err = damageEvidenceLinks(root, fenced); err != nil {
			return err
		}
		dir, err := openCheckpointDir(root, m.CheckpointID)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer unix.Close(dir)
		names, err := inventory(dir, len(collectionNames))
		if err != nil || len(names) != len(collectionNames) || !linkedCollectionEntry(root, m.CheckpointID, prov.Directory) {
			return ErrRecoveryRequired
		}
		evidence = DamageEvidence{CheckpointID: m.CheckpointID, ManifestSHA256: fenced.ManifestSHA256, FenceSHA256: fenceSHA, DiagnosisSHA256: fenced.SHA256(), ProvenanceSHA256: provenanceHash(prov)}
		for i, name := range collectionNames {
			o := fresh.Objects[i]
			if !linkedCollectionEntry(dir, name, prov.Files[i]) {
				return ErrRecoveryRequired
			}
			evidence.Objects[i] = DamageObjectEvidence{Name: name, State: o.State, Expected: o.Expected, Observed: *o.Observed, Errno: o.Errno}
		}
		return ctx.Err()
	})
	if err != nil {
		return zero, err
	}
	return evidence, nil
}

// DamageEvidenceHistory checks the accepted series and publication identities
// both before issuing a read-only grant and under the helper store lock.
func DamageEvidenceHistory(fenced DamageDiagnosis, history []DamageDiagnosis, p DamagePolicy) bool {
	// Match the control plane's complete-history limit. Never trim away Q10.
	if !p.Valid() || len(history) == 0 || len(history) > 64 || !DamagePreclaimOwnership(fenced) || !DamageFenceable(fenced) || DamageOperatorDisposal(fenced) {
		return false
	}
	for i, d := range history {
		if !d.Valid() || d.CheckpointID != fenced.CheckpointID || d.ManifestSHA256 != fenced.ManifestSHA256 || DamageJournalHold(d) || i > 0 && !d.ObservedAt.After(history[i-1].ObservedAt) {
			return false
		}
	}
	latest := history[len(history)-1]
	if latest.ObservedAt.After(fenced.ObservedAt) || !SameDamageObservations(latest, fenced) {
		return false
	}
	switch fenced.Class {
	case DamageD1, DamageD2:
	case DamageD5:
		// Persistence of the same errno at the same name is insufficient
		// when the inode, ownership record or publication has changed.
		start := len(history) - 1
		for start > 0 && SameDamageObservations(history[start-1], fenced) {
			start--
		}
		if !DamageD5Persistent(history[start:], p) {
			return false
		}
	default:
		// Missing objects require a distinct durable damage intent. No legacy
		// intent can establish absence, including mixed missing/unreadable D3.
		return false
	}
	for _, o := range fenced.Objects[:5] {
		if o.Observed == nil {
			return false
		}
		observed := *o.Observed
		observed.MTimeNS = 0
		observed.SHA256 = o.Expected.SHA256
		if observed != o.Expected {
			return false
		}
	}
	return true
}

func requireNoDamageCollection(root int, id string) error {
	if err := requireNoExportHold(root, id); err != nil {
		return err
	}
	for _, suffix := range []string{".collection-intent.json", ".collected.json", ".ordinary-collection-intent.json", ".ordinary-collected.json"} {
		var st unix.Stat_t
		if unix.Fstatat(root, id+suffix, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Refuse stale names before opening large files and again after reading.
// An unreadable object can have an identity even when the read failed
// before the ordinary diagnosis could check it against publication.
func damageEvidenceLinks(root int, d DamageDiagnosis) error {
	id := d.CheckpointID
	if err := requireNoDamageCollection(root, id); err != nil {
		return err
	}
	dir, err := openCheckpointDir(root, id)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer unix.Close(dir)
	for i, o := range d.Objects {
		parent, name := dir, o.Name
		if i >= 5 {
			parent, name = root, id+o.Name
		}
		var st unix.Stat_t
		if o.Observed == nil || unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return ErrRecoveryRequired
		}
		want := *o.Observed
		want.SHA256 = ""
		if damageIdentity(&st) != want || i >= 5 && (want.Bytes > damageRecordKeep || !damageRecordMetadataValid(want)) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
