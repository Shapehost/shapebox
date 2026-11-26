package checkpoint

import (
	"bytes"
	"encoding/json"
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
