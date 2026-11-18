package checkpoint

import (
	"bytes"
	"encoding/json"
	"os"
)

// ValidateCollectionSnapshot validates already-captured completed collection
// history. It performs no filesystem access, synchronization, mutation or
// authorization. The caller must independently prove absence of the exact old
// published directory and retained runtime/capture paths under held root FDs.
func ValidateCollectionSnapshot(intentRaw, collectedRaw, provenanceRaw []byte, expected CollectionReceipt, ownership Ownership, historicalGID uint32) error {
	if !expected.Valid() || expected.Integrity != nil || !sameCollectionOwnership(expected.Ownership, ownership) {
		return ErrRecoveryRequired
	}
	decodeCanonical := func(raw []byte, out any) bool {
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
	var in collectionIntent
	var result CollectionReceipt
	if !decodeCanonical(intentRaw, &in) || !decodeCanonical(collectedRaw, &result) || !in.validWithOwner(uint32(os.Geteuid()), historicalGID) || in.Integrity != nil || !in.Manifest.Equal(expected.Manifest) || !sameCollectionOwnership(in.Ownership, ownership) {
		return ErrRecoveryRequired
	}
	// The live store refuses a receipt whose intent carried another disposal
	// chain (collectWithIntegrityAndDisposals). The version follows from the
	// references and the ownership version, both already bound. A version 1
	// intent has no references, so this changes nothing for version 1 history.
	if !sameResumeDisposals(in.ResumeDisposals, expected.ResumeDisposals) {
		return ErrRecoveryRequired
	}
	got, e := json.Marshal(result)
	want, e2 := json.Marshal(expected)
	if e != nil || e2 != nil || !bytes.Equal(got, want) {
		return ErrRecoveryRequired
	}
	return ValidatePublicationSnapshot(provenanceRaw, expected.Manifest, in.Directory, in.Files)
}
