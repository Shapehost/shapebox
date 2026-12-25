// Package release verifies offline, explicitly trusted release archives. It never
// executes binaries, installs services, or discovers trust keys from an archive.
package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const MaxManifestBytes = 64 << 10
const MaxArchiveBytes = 256 << 20
const MaxFileBytes = 128 << 20
const MaxTotalBytes = 512 << 20

// Format is the only signed manifest format this verifier and the release builder
// accept (rename slice R5, docs/design/rename-shapebox.md §4.3.2, owner answer Q6).
// It names the product Product, signs under domain, and keeps every rule of the
// formats before it: one SBOM per shipped binary (sbom.go, REL-11) and the licence
// files (license.go, REL-04). Formats 1-3 are agents-cloud releases, signed under the
// frozen agents-cloud/release-manifest/v1 domain; they are refused here with a
// *FormatError and stay verifiable only by their own tools at their own commits
// (scripts/release/verify-bootstrap.py, verify-bootstrap-v3.py and the companion
// verifier each such release ships). The format number is signed, so it cannot be
// changed without breaking the signature.
const Format = 4

// Product is the signed product name of a Format manifest.
const Product = "shapebox"

// domain separates release-manifest signatures from every other Ed25519 use of the
// release key. It is new with Format (formats added after the rename use
// shapebox/<name>/vN; internal/docscheck/frozen_format_ids_test.go).
const domain = "shapebox/release-manifest/v1\x00"

var ErrInvalid = errors.New("invalid release artifact")

// ErrUnsupportedFormat is the class of a *FormatError.
var ErrUnsupportedFormat = errors.New("release_manifest_format_unsupported")

// FormatError refuses a manifest of any format other than Format, naming the
// format it found. It is also ErrInvalid: this verifier cannot authenticate it.
type FormatError struct{ Format int }

func (e *FormatError) Error() string {
	return fmt.Sprintf("release_manifest_format_unsupported: manifest format %d is not supported; this verifier accepts only format %d (formats 1-3 are pre-rename releases: verify one with scripts/release/verify-bootstrap-v3.py and the companion verifier it ships)", e.Format, Format)
}
func (e *FormatError) Is(target error) bool {
	return target == ErrUnsupportedFormat || target == ErrInvalid
}

var versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

type Entry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}
type Archive struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Format       int     `json:"format"`
	Product      string  `json:"product"`
	Version      string  `json:"version"`
	SourceCommit string  `json:"source_commit"`
	GoVersion    string  `json:"go_version"`
	OS           string  `json:"os"`
	Arch         string  `json:"arch"`
	KeyID        string  `json:"key_id"`
	Archive      Archive `json:"archive"`
	Files        []Entry `json:"files"`
}

// Expectation is what the operator names independently of the archive. The verifier
// refuses a manifest for another version, OS or arch.
//
// MinSecurityEpoch is an optional floor the operator asserts (`--min-security-epoch`,
// docs/design/release-anti-rollback.md §3.6). A release whose security epoch is below
// it is refused with a *SecurityFloorError after every other check passed, and
// extraction then publishes nothing. A release without compat.json, or with a version
// 1 record, has epoch 0. The verifier reads no installed state: 0 (the default) checks
// nothing.
type Expectation struct {
	Version, OS, Arch string
	MinSecurityEpoch  int

	// Supply both pins from an independent review or leave both empty.
	// VerifyMetadata compares the signed archive digest only. It never
	// reads the archive or attests to its contents.
	ExpectedSourceCommit, ExpectedArchiveSHA256 string
}

func (want Expectation) matchesReview(m Manifest) bool {
	commit, archive := want.ExpectedSourceCommit, want.ExpectedArchiveSHA256
	if commit == "" && archive == "" {
		return true
	}
	// The canonical manifest already requires lowercase hexadecimal
	// fields of the exact lengths. Reject zero placeholders as well.
	return commit == m.SourceCommit && archive == m.Archive.SHA256 &&
		commit != strings.Repeat("0", 40) && archive != strings.Repeat("0", 64)
}

func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}
func validPath(s string) bool {
	if len(s) == 0 || len(s) > 100 || strings.HasPrefix(s, "/") {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '+' || c == '/') {
			return false
		}
	}
	for _, c := range strings.Split(s, "/") {
		if c == "" || c == "." || c == ".." {
			return false
		}
	}
	return true
}
func validVersion(v string) bool {
	if len(v) > 128 || !versionPattern.MatchString(v) {
		return false
	}
	pre := strings.SplitN(strings.TrimPrefix(v, "v"), "+", 2)[0]
	if p := strings.SplitN(pre, "-", 2); len(p) == 2 {
		for _, id := range strings.Split(p[1], ".") {
			numeric := true
			for _, c := range id {
				if c < '0' || c > '9' {
					numeric = false
				}
			}
			if numeric && len(id) > 1 && id[0] == '0' {
				return false
			}
		}
	}
	return true
}
func Canonical(m Manifest) ([]byte, error) {
	if m.Format != Format {
		return nil, &FormatError{Format: m.Format}
	}
	if m.Product != Product || !validVersion(m.Version) || !commitPattern.MatchString(m.SourceCommit) || m.GoVersion != "go1.27.3" || m.OS != "linux" || m.Arch != "amd64" || !digestPattern.MatchString(m.KeyID) || !validPath(m.Archive.Name) || strings.Contains(m.Archive.Name, "/") || !strings.HasSuffix(m.Archive.Name, ".tar.gz") || m.Archive.Size <= 0 || m.Archive.Size > MaxArchiveBytes || !digestPattern.MatchString(m.Archive.SHA256) || len(m.Files) == 0 || len(m.Files) > 64 {
		return nil, ErrInvalid
	}
	var total int64
	prior := ""
	for _, f := range m.Files {
		if !validPath(f.Path) || f.Path <= prior || f.Size < 0 || f.Size > MaxFileBytes || !digestPattern.MatchString(f.SHA256) || (f.Mode != 0644 && f.Mode != 0755) {
			return nil, ErrInvalid
		}
		for _, p := range m.Files {
			if p.Path != f.Path && strings.HasPrefix(f.Path, p.Path+"/") {
				return nil, ErrInvalid
			}
		}
		total += f.Size
		if total > MaxTotalBytes {
			return nil, ErrInvalid
		}
		prior = f.Path
	}
	if _, ok := sbomEntries(m); !ok || !licenseEntries(m) {
		return nil, ErrInvalid
	}
	b, e := json.Marshal(m)
	if e != nil {
		return nil, e
	}
	b = append(b, '\n')
	if len(b) > MaxManifestBytes {
		return nil, ErrInvalid
	}
	return b, nil
}
func decodeCanonical(b []byte) (Manifest, error) {
	var m Manifest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil {
		return m, ErrInvalid
	}
	// The format is checked before the signature. A pre-rename manifest is signed
	// under the old domain and would otherwise fail only as a bad signature; it is
	// refused by its format instead, so the operator learns which verifier to use.
	if m.Format != Format {
		return Manifest{}, &FormatError{Format: m.Format}
	}
	canonical, e := Canonical(m)
	if e != nil || !bytes.Equal(canonical, b) {
		return Manifest{}, ErrInvalid
	}
	return m, nil
}
func Sign(m Manifest, key ed25519.PrivateKey) ([]byte, []byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, nil, ErrInvalid
	}
	if m.KeyID != KeyID(key.Public().(ed25519.PublicKey)) {
		return nil, nil, ErrInvalid
	}
	b, e := Canonical(m)
	if e != nil {
		return nil, nil, e
	}
	return b, ed25519.Sign(key, append([]byte(domain), b...)), nil
}
