package releasebuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/release"
	"github.com/ccycv/agents-cloud/internal/securityepoch"
)

// compatDeclaration is the tracked, release-author input for the signed compatibility
// record (docs/design/node-service-upgrade.md §3.2, slice U1). It is the record without
// source_commit, which the build fills from the clean source revision it builds. The
// values are per-release declarations: the build only checks their form, never their
// truth. helper_start_writes_state is checked against a drained workspace by the
// release test that slice U3's disposable systemd container runs.
type compatDeclaration struct {
	Version                *int     `json:"version"`
	Release                *string  `json:"release"`
	CPMinSchemaVersion     *int     `json:"cp_min_schema_version"`
	NodeRollbackFloor      *string  `json:"node_rollback_floor"`
	SecurityEpoch          *int     `json:"security_epoch"`
	HelperStartWritesState *bool    `json:"helper_start_writes_state"`
	PreflightDigestVersion *int     `json:"preflight_digest_version"`
	SnapshotFormat         *string  `json:"snapshot_format"`
	TransitionFrom         []string `json:"transition_from"`
}

// compatDeclarationKeys is the exact key set of a version 1 declaration: every record
// field except source_commit. A version 2 declaration also has securityEpochKey
// (docs/design/release-anti-rollback.md §3.1).
var compatDeclarationKeys = map[string]bool{"version": true, "release": true, "cp_min_schema_version": true, "node_rollback_floor": true, "helper_start_writes_state": true, "preflight_digest_version": true, "snapshot_format": true, "transition_from": true}

const securityEpochKey = "security_epoch"

var errCompatDeclaration = errors.New("release compatibility declaration missing or invalid")

// decodeCompatDeclaration refuses an unknown or duplicate key, a missing field, a null
// and trailing data, then builds the canonical record for this version and revision.
func decodeCompatDeclaration(b []byte, version, head string) ([]byte, error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(b, &keys) != nil {
		return nil, errCompatDeclaration
	}
	_, epochKey := keys[securityEpochKey]
	want := len(compatDeclarationKeys)
	if epochKey {
		want++
	}
	if len(keys) != want {
		return nil, errCompatDeclaration
	}
	for key, raw := range keys {
		// encoding/json matches field names case-insensitively, so the exact key set
		// is checked here rather than left to DisallowUnknownFields.
		if !(compatDeclarationKeys[key] || key == securityEpochKey) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, errCompatDeclaration
		}
	}
	if duplicateKey(b) {
		return nil, errCompatDeclaration
	}
	var d compatDeclaration
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, errCompatDeclaration
	}
	if d.Version == nil || d.Release == nil || d.CPMinSchemaVersion == nil || d.NodeRollbackFloor == nil || d.HelperStartWritesState == nil || d.PreflightDigestVersion == nil || d.SnapshotFormat == nil || d.TransitionFrom == nil || *d.Release != version {
		return nil, errCompatDeclaration
	}
	// CanonicalCompat refuses security_epoch in a version 1 declaration and its absence
	// in a version 2 one.
	c := release.Compat{Version: *d.Version, Release: *d.Release, SourceCommit: head, CPMinSchemaVersion: *d.CPMinSchemaVersion, NodeRollbackFloor: *d.NodeRollbackFloor, SecurityEpoch: d.SecurityEpoch, HelperStartWritesState: *d.HelperStartWritesState, PreflightDigestVersion: *d.PreflightDigestVersion, SnapshotFormat: *d.SnapshotFormat, TransitionFrom: d.TransitionFrom}
	out, e := release.CanonicalCompat(c)
	if e != nil {
		return nil, errCompatDeclaration
	}
	return out, nil
}

// duplicateKey reports a repeated top-level key, which encoding/json would otherwise
// resolve silently to the last value.
func duplicateKey(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, e := dec.Token(); e != nil || t != json.Delim('{') {
		return true
	}
	seen := map[string]bool{}
	for dec.More() {
		t, e := dec.Token()
		key, ok := t.(string)
		if e != nil || !ok || seen[key] {
			return true
		}
		seen[key] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return true
		}
	}
	return false
}

// compatFile stages the canonical record from a tracked declaration. An empty
// declaration path ships no record, so a build without -compat is byte-identical to a
// build before slice U1.
func compatFile(repo, stage, declaration, version, head string) ([]release.Entry, error) {
	if declaration == "" {
		return nil, nil
	}
	if !filepath.IsLocal(declaration) || filepath.Clean(declaration) != declaration {
		return nil, errCompatDeclaration
	}
	source := filepath.Join(repo, declaration)
	if !inside(repo, source) {
		return nil, errCompatDeclaration
	}
	raw, e := readPackaged(repo, source)
	if e != nil {
		return nil, errCompatDeclaration
	}
	data, e := decodeCompatDeclaration(raw, version, head)
	if e != nil {
		return nil, e
	}
	if e = checkSourceEpoch(repo, data); e != nil {
		return nil, e
	}
	target := filepath.Join(stage, filepath.FromSlash(release.CompatPath))
	if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
		return nil, errors.New("staging directory unavailable")
	}
	if e = exclusive(target, data, 0600); e != nil {
		return nil, errors.New("compatibility record could not be staged")
	}
	return []release.Entry{{Path: release.CompatPath, Size: int64(len(data)), SHA256: digest(data), Mode: 0644}}, nil
}

var errSourceEpoch = errors.New("release compatibility declaration security_epoch differs from the source's securityepoch.Current")

// checkSourceEpoch refuses a record whose security epoch differs from the constant
// that the binaries built from this source carry (securityepoch.Current, read from the
// clean source tree rather than from release-build's own binary). A source tree from
// before the mechanism has no constant: its binaries have epoch 0, so it may declare a
// version 1 record (epoch 0) but never a version 2 one.
func checkSourceEpoch(repo string, record []byte) error {
	var c struct {
		Version       int  `json:"version"`
		SecurityEpoch *int `json:"security_epoch"`
	}
	if json.Unmarshal(record, &c) != nil {
		return errCompatDeclaration
	}
	declared := 0
	if c.SecurityEpoch != nil {
		declared = *c.SecurityEpoch
	}
	source := filepath.Join(repo, filepath.FromSlash(securityepoch.SourcePath))
	if _, e := os.Lstat(source); errors.Is(e, fs.ErrNotExist) {
		if c.Version != 1 {
			return errSourceEpoch
		}
		return nil
	}
	raw, e := readPackaged(repo, source)
	if e != nil {
		return errSourceEpoch
	}
	current, e := securityepoch.ParseCurrent(raw)
	if e != nil || current != declared {
		return errSourceEpoch
	}
	return nil
}
