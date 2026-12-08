package checkpoint

import (
	"bytes"
	"encoding/json"
	"os"
)

// decodeSnapshotRecord decodes one already-captured store record exactly as
// readCollectionJSON does: bounded, no unknown fields, canonical bytes with
// the store's trailing newline.
func decodeSnapshotRecord(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > 128<<10 {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return false
	}
	canonical, e := json.Marshal(out)
	return e == nil && bytes.Equal(raw, append(canonical, '\n'))
}

// ValidateDiskRecoverySnapshot is the pure counterpart of
// validateIntegrityProvenance for a caller that already holds the directory
// lock and captured the publication provenance bytes. It proves only that
// evidence is the D1 integrity evidence of this exact publication: the
// evidence is valid for the manifest (at least one of memory and state
// differs, root and data are not covered), names the provenance record by its
// hash, and names the memory and state inodes and sizes the publication
// recorded. It never authorizes a claim, a cold recovery or a removal. The
// caller must separately prove that the observed objects equal provenance
// (ValidatePublicationSnapshot), that root, data and manifest equal the
// manifest, and that memory and state hash to the evidence's observed digests.
func ValidateDiskRecoverySnapshot(provenanceRaw []byte, m Manifest, evidence DiskRecoveryEvidence) error {
	var p publicationProvenance
	if !m.Valid() || !decodeSnapshotRecord(provenanceRaw, &p) || !p.valid() || !p.Manifest.Equal(m) {
		return ErrRecoveryRequired
	}
	if !evidence.ValidFor(m) || provenanceHash(p) != evidence.ProvenanceSHA256 {
		return ErrRecoveryRequired
	}
	for _, x := range []struct {
		o ArtifactObservation
		i int
	}{{evidence.Memory, 2}, {evidence.State, 3}} {
		v := p.Files[x.i]
		if x.o.Device != v.Device || x.o.Inode != v.Inode || x.o.Bytes != v.Bytes {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// ValidateDamagedCollectionSnapshot validates already-captured completed
// integrity-marked (D1) collection history: the intent and receipt that
// CollectDamaged writes and the retained publication provenance. It is the
// integrity counterpart of ValidateCollectionSnapshot, which keeps refusing
// every integrity-marked receipt because none of its callers' writers can
// produce one.
//
// An integrity-marked receipt is accepted only as proof that the objects its
// intent lists were collected. The caller supplies the evidence it accepted
// independently (for D1, the exact abort's refusal evidence) and the receipt
// it expects. The function refuses:
//
//   - a receipt or intent whose evidence is not exactly that evidence, or
//     whose evidence does not verify against the provenance hash and the
//     publication's memory and state inodes;
//   - a receipt that claims the checkpoint is still usable: evidence without
//     a differing memory or state digest, or retired ownership that names a
//     resume claim, runtime, resume exit or retired attempt, or any revision
//     other than the damaged-retirement revision 2;
//   - an intent whose recorded objects are not exactly the provenance objects
//     (validateDamagedCollection), or a version 2 / disposal-chain receipt,
//     which the live collector never combines with integrity evidence.
//
// Its only writer is a checkpoint delete after an abort (CleanupCheckpoint).
// Its only reader is the reboot inventory's checkpoint-deleted owner adapter
// (CKP-102, design docs/design/reboot-checkpoint-deleted-owner.md §3.3),
// which calls it exactly for the pin the delete command's own abort names,
// with that abort's evidence.
//
// Like ValidateCollectionSnapshot it performs no filesystem access,
// synchronization, mutation or authorization; the caller must independently
// prove the old published directory absent under held root FDs.
func ValidateDamagedCollectionSnapshot(intentRaw, collectedRaw, provenanceRaw []byte, expected CollectionReceipt, evidence DiskRecoveryEvidence, ownership Ownership, historicalGID uint32) error {
	if expected.Version != 1 || len(expected.ResumeDisposals) != 0 || expected.Integrity == nil || *expected.Integrity != evidence || !expected.Valid() || !sameCollectionOwnership(expected.Ownership, ownership) {
		return ErrRecoveryRequired
	}
	// RetireDamaged moves exactly source_exited revision 1 to retired
	// revision 2; anything else names a consumer or a later history.
	if ownership.Revision != 2 || ownership.SourceExit == nil || ownership.Resume != nil || ownership.Runtime != nil || ownership.ResumeExit != nil || len(ownership.RetiredAttempts) != 0 {
		return ErrRecoveryRequired
	}
	var in collectionIntent
	var result CollectionReceipt
	if !decodeSnapshotRecord(intentRaw, &in) || !decodeSnapshotRecord(collectedRaw, &result) || !in.validWithOwner(uint32(os.Geteuid()), historicalGID) {
		return ErrRecoveryRequired
	}
	if in.Version != 1 || len(in.ResumeDisposals) != 0 || !sameIntegrity(in.Integrity, &evidence) || !in.Manifest.Equal(expected.Manifest) || !sameCollectionOwnership(in.Ownership, ownership) {
		return ErrRecoveryRequired
	}
	got, e := json.Marshal(result)
	want, e2 := json.Marshal(expected)
	if e != nil || e2 != nil || !bytes.Equal(got, want) {
		return ErrRecoveryRequired
	}
	if e := ValidateDiskRecoverySnapshot(provenanceRaw, expected.Manifest, evidence); e != nil {
		return e
	}
	// validateDamagedCollection: the intent recorded exactly the publication
	// objects, so the collector removed only provenance-bound inodes.
	return ValidatePublicationSnapshot(provenanceRaw, expected.Manifest, in.Directory, in.Files)
}
