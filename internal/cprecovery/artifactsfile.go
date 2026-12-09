package cprecovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// The artifacts.json read bound is derived from the write-side bounds, so the
// writer and every reader (VerifyBackup, restore, the scheduled restore check
// and OpenSealed) agree on what a backup may hold (OPS-40). Before, backup
// accepted maxArtifactReferences references while readers stopped at 64 MiB,
// about 47,500 references with the longest identifiers.
//
// The bound is the exact encoded size of an artifact manifest at
// maxArtifactReferences references and maxExcludedStates excluded states, each
// field at the longest value validation accepts. Identifiers are restricted to
// characters JSON never escapes, so the encoded size depends only on lengths.
const (
	maxExcludedStates  = 32
	excludedStateChars = 32
)

var excludedStatePattern = regexp.MustCompile(fmt.Sprintf(`^[a-z0-9_]{1,%d}$`, excludedStateChars))

// maxArtifactsDocumentBytes is the one bound used to write and read
// artifacts.json (about 141 MB). Memory for it is spent only by the recovery
// tool: backup holds the encoded file and its decoded copy while it checks it.
var maxArtifactsDocumentBytes = artifactsDocumentLimit(maxArtifactReferences)

// worstArtifactReference returns reference i with every field at the longest
// encoding ArtifactReference.validate accepts: 128-character project and
// backend IDs, the longest state, scope and format, and the root and data disk
// sizes with the most decimal digits that still fit MaxLogicalBytes.
func worstArtifactReference(i int) ArtifactReference {
	half := snapshotexport.MaxLogicalBytes / 2
	project, backend := strings.Repeat("p", 128), strings.Repeat("b", 128)
	id := fmt.Sprintf("%032x", i)
	return ArtifactReference{
		PublicationID: id, ProjectID: project, SnapshotID: id, State: "released",
		BackendID: backend, BackendConfigSHA256: strings.Repeat("d", 64), BackendScope: "independent_unqualified",
		ManifestVersion: snapshotexport.VersionV2, ManifestFormat: "raw-zero-gzip-v2", ManifestSHA256: strings.Repeat("e", 64),
		Source: snapshotexport.SourceSpec{ProjectID: project, SnapshotID: id, SourceManifestSHA256: strings.Repeat("a", 64),
			Root: snapshotexport.DiskSpec{Bytes: half, SHA256: strings.Repeat("b", 64)},
			Data: snapshotexport.DiskSpec{Bytes: snapshotexport.MaxLogicalBytes - half, SHA256: strings.Repeat("c", 64)}},
	}
}

// worstArtifactSet returns an artifact manifest of n worst-case references and
// the largest excluded-state map encodeArtifacts accepts.
func worstArtifactSet(n int) ArtifactSet {
	set := ArtifactSet{Version: 1, References: make([]ArtifactReference, n), Excluded: map[string]int{}}
	for i := range set.References {
		set.References[i] = worstArtifactReference(i)
	}
	for i := 0; i < maxExcludedStates; i++ {
		set.Excluded[fmt.Sprintf("%0*d", excludedStateChars, i)] = math.MaxInt
	}
	return set
}

// artifactsDocumentLimit is the encoded size of worstArtifactSet(n). Every
// reference adds the same number of bytes, so it is computed from one and two.
func artifactsDocumentLimit(n int) int64 {
	one, err1 := marshalArtifacts(worstArtifactSet(1))
	two, err2 := marshalArtifacts(worstArtifactSet(2))
	if err1 != nil || err2 != nil {
		panic("cprecovery: worst-case artifact manifest does not encode")
	}
	return int64(len(one)) + int64(n-1)*int64(len(two)-len(one))
}

// marshalArtifacts is the artifacts.json encoding backup writes.
func marshalArtifacts(set ArtifactSet) ([]byte, error) {
	raw, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DocumentTooLargeError reports a backup document larger than the bound its
// reader accepts. It is distinct from a malformed document: the content may be
// valid, but no release with this bound will read it.
type DocumentTooLargeError struct {
	Name  string
	Bytes int64
	Limit int64
}

func (e *DocumentTooLargeError) Error() string {
	return fmt.Sprintf("%s is too large: %d bytes exceeds the %d-byte limit", e.Name, e.Bytes, e.Limit)
}

// ErrArtifactsMalformed reports an artifacts.json that is missing,
// unprotected or not a strict artifact manifest encoding.
var ErrArtifactsMalformed = errors.New(artifactsFile + " is malformed")

// ArtifactsReadbackError reports that backup wrote an artifacts.json that the
// verify and restore reader refuses. The backup is incomplete (no
// manifest.json) and must not be used.
type ArtifactsReadbackError struct{ Err error }

func (e *ArtifactsReadbackError) Error() string {
	return "backup wrote an " + artifactsFile + " that verify-backup and restore cannot read back: " + e.Err.Error()
}
func (e *ArtifactsReadbackError) Unwrap() error { return e.Err }

// encodeArtifacts encodes a collected artifact manifest for backup and refuses
// one that the readers would refuse for its size. The excluded-state map is
// bounded here because it is part of the derived read bound.
func encodeArtifacts(set ArtifactSet) ([]byte, error) {
	if len(set.Excluded) > maxExcludedStates {
		return nil, errors.New("artifact manifest has too many excluded states")
	}
	for state, n := range set.Excluded {
		if !excludedStatePattern.MatchString(state) || n < 0 {
			return nil, errors.New("artifact manifest excluded state is malformed")
		}
	}
	raw, err := marshalArtifacts(set)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxArtifactsDocumentBytes {
		return nil, &DocumentTooLargeError{Name: artifactsFile, Bytes: int64(len(raw)), Limit: maxArtifactsDocumentBytes}
	}
	return raw, nil
}

// readArtifacts is the one artifacts.json reader: verify-backup, restore and
// the scheduled run (through VerifyBackup) and backup's own read-back.
func readArtifacts(path string) (ArtifactSet, error) {
	var set ArtifactSet
	raw, err := readProtected(path, maxArtifactsDocumentBytes)
	var tooLarge *DocumentTooLargeError
	if errors.As(err, &tooLarge) {
		return set, err
	}
	if err != nil || strictJSON(raw, &set) != nil {
		return set, ErrArtifactsMalformed
	}
	if err = set.validate(); err != nil {
		return set, errors.New("artifact manifest is malformed")
	}
	return set, nil
}

// artifactsWritten runs between writing and reading back artifacts.json;
// tests use it to damage the file, as sealWritten does for a sealed backup.
var artifactsWritten = func(string) {}

// writeArtifacts creates artifacts.json from raw and reads it back with
// readArtifacts. Backup fails unless the read-back equals what it collected.
func writeArtifacts(path string, raw []byte, want ArtifactSet) error {
	if err := createPrivateFile(path, raw); err != nil {
		return err
	}
	artifactsWritten(path)
	got, err := readArtifacts(path)
	if err != nil {
		return &ArtifactsReadbackError{Err: err}
	}
	if !reflect.DeepEqual(got, want) {
		return &ArtifactsReadbackError{Err: errors.New("read-back differs from the collected manifest")}
	}
	return nil
}
