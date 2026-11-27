package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// CompatPath is the release compatibility record (docs/design/node-service-upgrade.md
// §3.2, slice U1). It is an ordinary signed-manifest file entry, so the manifest format
// does not change, and a release without it still verifies. Only a release that carries
// it can later be a node-service upgrade target.
const CompatPath = "share/agents-cloud/compat.json"

// MaxCompatBytes bounds the record. A canonical record with the largest allowed
// transition_from list stays well below it.
const MaxCompatBytes = 8 << 10

// MaxTransitionFrom bounds the helper hashes a class (iii) carry may come from.
const MaxTransitionFrom = 64

var snapshotFormatPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Compat is version 1 of the compatibility record. Field order is the canonical
// encoding order. Every field is required and none has a default: the strict reader
// refuses a missing field, an unknown field and a null (in particular for
// helper_start_writes_state).
type Compat struct {
	Version                int    `json:"version"`
	Release                string `json:"release"`
	SourceCommit           string `json:"source_commit"`
	CPMinSchemaVersion     int    `json:"cp_min_schema_version"`
	NodeRollbackFloor      string `json:"node_rollback_floor"`
	HelperStartWritesState bool   `json:"helper_start_writes_state"`
	PreflightDigestVersion int    `json:"preflight_digest_version"`
	SnapshotFormat         string `json:"snapshot_format"`
	// TransitionFrom is sorted ascending without duplicates, and may be empty
	// (never null).
	TransitionFrom []string `json:"transition_from"`
}

// CompatRecord is a verified record and the SHA-256 of its exact signed bytes.
type CompatRecord struct {
	SHA256 string `json:"sha256"`
	Record Compat `json:"record"`
}

func (c Compat) valid() bool {
	if c.Version != 1 || !validVersion(c.Release) || !commitPattern.MatchString(c.SourceCommit) || c.CPMinSchemaVersion < 1 || c.CPMinSchemaVersion > 9999 || !validVersion(c.NodeRollbackFloor) || (c.PreflightDigestVersion != 1 && c.PreflightDigestVersion != 2) || !snapshotFormatPattern.MatchString(c.SnapshotFormat) || c.TransitionFrom == nil || len(c.TransitionFrom) > MaxTransitionFrom {
		return false
	}
	// A release's own node agent and helper read every byte it writes, so its
	// rollback floor can never be newer than the release itself.
	if order, e := CompareVersions(c.NodeRollbackFloor, c.Release); e != nil || order > 0 {
		return false
	}
	prior := ""
	for _, h := range c.TransitionFrom {
		if !digestPattern.MatchString(h) || h <= prior {
			return false
		}
		prior = h
	}
	return true
}

// CanonicalCompat returns the only byte form the strict reader accepts.
func CanonicalCompat(c Compat) ([]byte, error) {
	if !c.valid() {
		return nil, ErrInvalid
	}
	b, e := json.Marshal(c)
	if e != nil {
		return nil, ErrInvalid
	}
	b = append(b, '\n')
	if len(b) > MaxCompatBytes {
		return nil, ErrInvalid
	}
	return b, nil
}

// DecodeCompat is the strict reader. It accepts only the canonical encoding of a
// valid record whose release and source commit equal the signed manifest's. A
// missing field, a null, a duplicate or unknown key, other whitespace or key order,
// and trailing bytes all differ from the canonical encoding and are refused.
func DecodeCompat(b []byte, m Manifest) (Compat, error) {
	var c Compat
	if len(b) == 0 || len(b) > MaxCompatBytes {
		return Compat{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(&struct{}{}) != io.EOF {
		return Compat{}, ErrInvalid
	}
	canonical, e := CanonicalCompat(c)
	if e != nil || !bytes.Equal(canonical, b) || c.Release != m.Version || c.SourceCommit != m.SourceCommit {
		return Compat{}, ErrInvalid
	}
	return c, nil
}

// compatEntry returns the manifest's compatibility entry, if any. The entry must be
// an ordinary non-executable file within the record's size bound.
func compatEntry(m Manifest) (*Entry, error) {
	for i := range m.Files {
		if m.Files[i].Path != CompatPath {
			continue
		}
		if m.Files[i].Mode != 0644 || m.Files[i].Size < 1 || m.Files[i].Size > MaxCompatBytes {
			return nil, ErrInvalid
		}
		return &m.Files[i], nil
	}
	return nil, nil
}

// captureFiles wraps an unpack callback so the bytes of the entries in paths are kept
// for decoding. unpack checks every entry's size and hash after the callback, so the
// captured bytes are trusted only once unpack has returned successfully.
func captureFiles(put func(Entry, io.Reader) error, paths map[string]bool, captured map[string][]byte) func(Entry, io.Reader) error {
	return func(entry Entry, r io.Reader) error {
		if paths[entry.Path] {
			var buf bytes.Buffer
			r = io.TeeReader(r, &buf)
			defer func() { captured[entry.Path] = buf.Bytes() }()
		}
		if put != nil {
			return put(entry, r)
		}
		_, e := io.CopyBuffer(io.Discard, r, make([]byte, 32<<10))
		return e
	}
}

// decodeCaptured decodes the captured compatibility bytes of a fully verified
// archive. A manifest without the entry yields nil.
func decodeCaptured(m Manifest, entry *Entry, captured []byte) (*CompatRecord, error) {
	if entry == nil {
		return nil, nil
	}
	sum := sha256.Sum256(captured)
	if int64(len(captured)) != entry.Size || hex.EncodeToString(sum[:]) != entry.SHA256 {
		return nil, ErrInvalid
	}
	c, e := DecodeCompat(captured, m)
	if e != nil {
		return nil, e
	}
	return &CompatRecord{SHA256: entry.SHA256, Record: c}, nil
}

// CompareVersions orders two release versions by SemVer 2.0.0 precedence. Build
// metadata does not take part, so two different versions can compare equal; callers
// that need a strict order must refuse that case themselves.
func CompareVersions(a, b string) (int, error) {
	if !validVersion(a) || !validVersion(b) {
		return 0, ErrInvalid
	}
	// A numeric part that does not fit 64 bits has no reliable order here, so it is
	// refused rather than compared as text.
	split := func(v string) ([3]uint64, []string, bool) {
		v = strings.SplitN(strings.TrimPrefix(v, "v"), "+", 2)[0]
		core, pre, _ := strings.Cut(v, "-")
		var n [3]uint64
		for i, p := range strings.Split(core, ".") {
			var e error
			if n[i], e = strconv.ParseUint(p, 10, 64); e != nil {
				return n, nil, false
			}
		}
		if pre == "" {
			return n, nil, true
		}
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if _, e := strconv.ParseUint(id, 10, 64); isDigits(id) && e != nil {
				return n, nil, false
			}
		}
		return n, ids, true
	}
	an, ap, aok := split(a)
	bn, bp, bok := split(b)
	if !aok || !bok {
		return 0, ErrInvalid
	}
	for i := range an {
		if an[i] != bn[i] {
			return cmpUint(an[i], bn[i]), nil
		}
	}
	switch {
	case ap == nil && bp == nil:
		return 0, nil
	case ap == nil:
		return 1, nil
	case bp == nil:
		return -1, nil
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if c := compareIdentifier(ap[i], bp[i]); c != 0 {
			return c, nil
		}
	}
	return cmpUint(uint64(len(ap)), uint64(len(bp))), nil
}
func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
func compareIdentifier(a, b string) int {
	an, _ := strconv.ParseUint(a, 10, 64)
	bn, _ := strconv.ParseUint(b, 10, 64)
	aNumeric, bNumeric := isDigits(a), isDigits(b)
	switch {
	case aNumeric && bNumeric:
		return cmpUint(an, bn)
	case aNumeric:
		return -1
	case bNumeric:
		return 1
	}
	return strings.Compare(a, b)
}
func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
