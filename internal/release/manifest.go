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
	"regexp"
	"strings"
)

const MaxManifestBytes = 64 << 10
const MaxArchiveBytes = 256 << 20
const MaxFileBytes = 128 << 20
const MaxTotalBytes = 512 << 20
const domain = "agents-cloud/release-manifest/v1\x00"

var ErrInvalid = errors.New("invalid release artifact")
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
	if (m.Format != 1 && m.Format != FormatSBOM && m.Format != FormatLicense) || m.Product != "agents-cloud" || !validVersion(m.Version) || !commitPattern.MatchString(m.SourceCommit) || m.GoVersion != "go1.27.3" || m.OS != "linux" || m.Arch != "amd64" || !digestPattern.MatchString(m.KeyID) || !validPath(m.Archive.Name) || strings.Contains(m.Archive.Name, "/") || !strings.HasSuffix(m.Archive.Name, ".tar.gz") || m.Archive.Size <= 0 || m.Archive.Size > MaxArchiveBytes || !digestPattern.MatchString(m.Archive.SHA256) || len(m.Files) == 0 || len(m.Files) > 64 {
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
	if requiresSBOM(m) {
		if _, ok := sbomEntries(m); !ok {
			return nil, ErrInvalid
		}
	}
	if requiresLicense(m) && !licenseEntries(m) {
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
