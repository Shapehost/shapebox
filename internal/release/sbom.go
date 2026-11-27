package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

// FormatSBOM is the first manifest format that makes SBOMs mandatory (REL-11). A
// format-1 manifest (every release built before it) verifies exactly as before:
// SBOM entries are ordinary files and nothing requires them. A FormatSBOM manifest
// must list, for every shipped binary bin/<name>, exactly one SBOM
// sbom/<name>.spdx.json and no other sbom/ entry, and each SBOM must be an SPDX 2.3
// document that describes exactly that binary by its signed SHA-256 and the
// manifest's version. The format number is signed, so it cannot be lowered without
// breaking the signature.
const FormatSBOM = 2

// MaxSBOMBytes bounds one SBOM. The largest shipped document (control-plane, with
// the vendored browser files) is far smaller.
const MaxSBOMBytes = 4 << 20

const sbomPrefix, sbomSuffix = "sbom/", ".spdx.json"

func requiresSBOM(m Manifest) bool { return m.Format >= FormatSBOM }

// sbomEntries checks a FormatSBOM manifest's file list and returns the SBOM path of
// every binary. It is part of the canonical-manifest rules, so a FormatSBOM manifest
// without its SBOMs can be neither signed nor verified.
func sbomEntries(m Manifest) (map[string]Entry, bool) {
	bins := map[string]Entry{}
	sboms := map[string]Entry{}
	for _, f := range m.Files {
		if name, ok := strings.CutPrefix(f.Path, "bin/"); ok {
			if strings.Contains(name, "/") {
				return nil, false
			}
			bins[name] = f
		}
		if rest, ok := strings.CutPrefix(f.Path, sbomPrefix); ok {
			name, ok := strings.CutSuffix(rest, sbomSuffix)
			if !ok || name == "" || strings.Contains(name, "/") || f.Mode != 0644 || f.Size < 1 || f.Size > MaxSBOMBytes {
				return nil, false
			}
			sboms[name] = f
		}
	}
	if len(bins) == 0 || len(bins) != len(sboms) {
		return nil, false
	}
	covered := map[string]Entry{}
	for name, bin := range bins {
		s, ok := sboms[name]
		if !ok {
			return nil, false
		}
		covered[s.Path] = bin
	}
	return covered, true
}

// spdxDescribed is the part of an SPDX 2.3 document the verifier binds: which
// packages the document describes, and their names, versions and checksums. Other
// SPDX fields are not interpreted.
type spdxDescribed struct {
	SPDXVersion string `json:"spdxVersion"`
	SPDXID      string `json:"SPDXID"`
	Packages    []struct {
		Name        string `json:"name"`
		SPDXID      string `json:"SPDXID"`
		VersionInfo string `json:"versionInfo"`
		Checksums   []struct {
			Algorithm string `json:"algorithm"`
			Value     string `json:"checksumValue"`
		} `json:"checksums"`
	} `json:"packages"`
	Relationships []struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

// checkSBOM verifies one SBOM's signed digest and that it describes exactly the
// binary bin, at the manifest's version.
func checkSBOM(m Manifest, entry, bin Entry, b []byte) bool {
	sum := sha256.Sum256(b)
	if int64(len(b)) != entry.Size || hex.EncodeToString(sum[:]) != entry.SHA256 {
		return false
	}
	var d spdxDescribed
	dec := json.NewDecoder(bytes.NewReader(b))
	if dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF || d.SPDXVersion != "SPDX-2.3" || d.SPDXID != "SPDXRef-DOCUMENT" {
		return false
	}
	described := ""
	for _, r := range d.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES" {
			if described != "" {
				return false
			}
			described = r.Related
		}
	}
	found := false
	for _, p := range d.Packages {
		if p.SPDXID != described {
			// Only the described package may claim a shipped binary's name.
			if strings.HasPrefix(p.Name, "bin/") {
				return false
			}
			continue
		}
		if found || p.Name != bin.Path || p.VersionInfo != m.Version {
			return false
		}
		sha := 0
		for _, c := range p.Checksums {
			if c.Algorithm == "SHA256" {
				if c.Value != bin.SHA256 {
					return false
				}
				sha++
			}
		}
		if sha != 1 {
			return false
		}
		found = true
	}
	return described != "" && found
}

// checkCaptured verifies every SBOM a FormatSBOM manifest requires, from the bytes
// captured during a fully verified unpack. A format-1 manifest needs none.
func checkCaptured(m Manifest, captured map[string][]byte) error {
	if !requiresSBOM(m) {
		return nil
	}
	covered, ok := sbomEntries(m)
	if !ok {
		return ErrInvalid
	}
	for _, f := range m.Files {
		if bin, ok := covered[f.Path]; ok && !checkSBOM(m, f, bin, captured[f.Path]) {
			return ErrInvalid
		}
	}
	return nil
}

// capturedPaths is the set of entries whose bytes verification keeps: the
// compatibility record if listed, and every SBOM a FormatSBOM manifest requires.
// It is empty for a format-1 manifest without a record.
func capturedPaths(m Manifest, compat *Entry) map[string]bool {
	paths := map[string]bool{}
	if compat != nil {
		paths[CompatPath] = true
	}
	if requiresSBOM(m) {
		covered, _ := sbomEntries(m)
		for p := range covered {
			paths[p] = true
		}
	}
	return paths
}
