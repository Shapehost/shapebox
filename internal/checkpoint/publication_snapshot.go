package checkpoint

import (
	"bytes"
	"encoding/json"
)

// PublicationObject describes an already-observed original publication object.
// It is not proof of filesystem access or permission to adopt that object.
type PublicationObject = collectionInode

// ValidatePublicationSnapshot is the pure counterpart of readProvenance for a
// caller that already holds the directory lock and has captured exact objects.
// File contents must be checked separately against the manifest's digests.
func ValidatePublicationSnapshot(raw []byte, m Manifest, directory PublicationObject, files [5]PublicationObject) error {
	if len(raw) == 0 || len(raw) > 128<<10 || !m.Valid() {
		return ErrRecoveryRequired
	}
	var p publicationProvenance
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil {
		return ErrRecoveryRequired
	}
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(raw, append(canonical, '\n')) || !p.valid() || !p.Manifest.Equal(m) || !samePublicationDirectory(p.Directory, directory) || p.Files != files {
		return ErrRecoveryRequired
	}
	return nil
}
