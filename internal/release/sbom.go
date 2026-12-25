package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
)

// SBOMs are mandatory in a Format manifest (REL-11, introduced by format 2): it must
// list, for every shipped binary bin/<name>, exactly one SBOM sbom/<name>.spdx.json
// and no other sbom/ entry, and each SBOM must be an SPDX 2.3 document that
// describes exactly that binary by its signed SHA-256 and the manifest's version.

// MaxSBOMBytes bounds one SBOM. The largest shipped document (control-plane, with
// the vendored browser files) is far smaller.
const MaxSBOMBytes = 4 << 20

const sbomPrefix, sbomSuffix = "sbom/", ".spdx.json"

// sbomEntries checks a manifest's file list and returns the SBOM path of every
// binary. It is part of the canonical-manifest rules, so a manifest without its
// SBOMs can be neither signed nor verified.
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

type spdxElement struct {
	SPDXID string `json:"SPDXID"`
}

// spdxDescribed is the part of an SPDX 2.3 document the verifier binds: which
// package the document describes, the package name, version and checksums,
// and any other element claiming either endpoint of the DESCRIBES edge.
type spdxDescribed struct {
	DocumentDescribes jsontext.Value `json:"documentDescribes"`
	SPDXVersion       string         `json:"spdxVersion"`
	SPDXID            string         `json:"SPDXID"`
	Files             []spdxElement  `json:"files"`
	Snippets          []spdxElement  `json:"snippets"`
	Packages          []struct {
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
	// Accept additional SPDX metadata, but never let repeated JSON names,
	// invalid UTF-8 or case folding change which binary is described.
	if json.Unmarshal(b, &d) != nil || d.SPDXVersion != "SPDX-2.3" || d.SPDXID != "SPDXRef-DOCUMENT" {
		return false
	}
	described := ""
	for _, r := range d.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES" {
			if described != "" || r.Related == "" || r.Related == d.SPDXID {
				return false
			}
			described = r.Related
		}
	}
	// SPDX also allows a document-level list and the inverse relationship.
	// Neither may name a different subject from the required forward edge.
	if described == "" {
		return false
	}
	// Keep the raw value to distinguish an omitted list from explicit null.
	if d.DocumentDescribes != nil {
		var subjects []string
		if json.Unmarshal(d.DocumentDescribes, &subjects) != nil || len(subjects) != 1 || subjects[0] != described {
			return false
		}
	}
	for _, r := range d.Relationships {
		if r.Related == d.SPDXID && r.Type == "DESCRIBED_BY" && r.Element != described {
			return false
		}
	}
	// SPDX IDs share a namespace across packages, files and snippets.
	// Keep both endpoints unambiguous without interpreting unrelated metadata.
	for _, elements := range [][]spdxElement{d.Files, d.Snippets} {
		for _, e := range elements {
			if e.SPDXID == d.SPDXID || e.SPDXID == described {
				return false
			}
		}
	}
	found := false
	for _, p := range d.Packages {
		if p.SPDXID == d.SPDXID {
			return false
		}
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
	return found
}

// checkCaptured verifies every SBOM the manifest requires, from the bytes captured
// during a fully verified unpack.
func checkCaptured(m Manifest, captured map[string][]byte) error {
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
// compatibility record if listed, and every SBOM the manifest requires.
func capturedPaths(m Manifest, compat *Entry) map[string]bool {
	paths := map[string]bool{}
	if compat != nil {
		paths[CompatPath] = true
	}
	covered, _ := sbomEntries(m)
	for p := range covered {
		paths[p] = true
	}
	return paths
}
