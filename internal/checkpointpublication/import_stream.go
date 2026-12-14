package checkpointpublication

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// importStream models an ordered transfer to a single scratch sink. Only
// the authenticated extent map and a rolling hash are retained. The caller
// serializes operations. No filesystem, object store or helper is involved.
type importStream struct {
	binding     ImportBinding
	observed    ImportObservation
	disks       [4]snapshotexport.Disk
	role, index int
	digest      hash.Hash
	failed      bool
	record      []byte
}

func beginImportStream(e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation) (*importStream, error) {
	m, err := importInputs(e, b, dcm, local, obs)
	if err != nil {
		return nil, err
	}
	if obs.ClaimOperationID != "" || obs.ClaimCommandSHA256 != "" {
		return nil, ErrImportIdentity
	}
	a := m.Artifacts
	return &importStream{binding: b, observed: obs, disks: [4]snapshotexport.Disk{a.Root, a.Data, a.Memory, a.State}, digest: sha256.New()}, nil
}

// Every replay rechecks the supplied bytes against the original extent.
// Indexing the trusted map avoids arithmetic on untrusted offsets or lengths.
func (s *importStream) write(b ImportBinding, index int, extent snapshotexport.Extent, body []byte) error {
	if s == nil || s.digest == nil || s.failed || s.record != nil || b != s.binding {
		return ErrImportIdentity
	}
	var role int
	switch extent.Role {
	case "root":
		role = 0
	case "data":
		role = 1
	case "memory":
		role = 2
	case "state":
		role = 3
	default:
		return ErrInvalid
	}
	d := s.disks[role]
	if role > s.role || (role == s.role && index > s.index) || index < 0 || index >= len(d.Extents) ||
		extent != d.Extents[index] || int64(len(body)) != extent.Length || extent.Length > snapshotexport.ChunkBytes || sumBytes(body) != extent.SHA256 {
		return ErrInvalid
	}
	if role < s.role || index < s.index {
		return nil
	}
	s.digest.Write(body)
	s.index++
	if s.index == len(d.Extents) {
		if hex.EncodeToString(s.digest.Sum(nil)) != d.SHA256 {
			s.failed = true
			return ErrInvalid
		}
		s.digest.Reset()
		s.index = 0
		s.role++
	}
	return nil
}

// seal compares a fresh destination observation with the authenticated
// begin observation. Exact retry recovers the first canonical record.
func (s *importStream) seal(b ImportBinding, obs ImportObservation, at time.Time) ([]byte, error) {
	if s == nil || s.failed || s.role != len(s.disks) || b != s.binding || at.IsZero() || at.Location() != time.UTC {
		return nil, ErrImportIdentity
	}
	if obs.ObservedClass != s.observed.ObservedClass {
		return nil, ErrClassMismatch
	}
	if obs != s.observed {
		return nil, ErrImportIdentity
	}
	if s.record == nil {
		raw, err := json.Marshal(importRecord{1, b, at})
		if err != nil || len(raw) > maxImportRecordBytes {
			return nil, ErrImportIdentity
		}
		s.record = raw
	}
	return bytes.Clone(s.record), nil
}
