package releasebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
)

// SBOM format: SPDX 2.3 JSON. It is an ISO/IEC 5962 standard, can carry the
// per-file SHA-256 hashes the vendored-library provenance records, and needs no
// third-party library to emit. The document is built from fixed struct field
// order and sorted inputs only, so identical inputs give identical bytes. The
// creation timestamp is the fixed epoch (matching the archive's mtime) instead
// of wall-clock time for that reason.

const sbomCreated = "1970-01-01T00:00:00Z"
const noAssertion = "NOASSERTION"

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}
type spdxExternalRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}
type spdxPackage struct {
	Name             string            `json:"name"`
	SPDXID           string            `json:"SPDXID"`
	VersionInfo      string            `json:"versionInfo,omitempty"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	CopyrightText    string            `json:"copyrightText"`
	SourceInfo       string            `json:"sourceInfo,omitempty"`
	Comment          string            `json:"comment,omitempty"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
}
type spdxFile struct {
	FileName         string         `json:"fileName"`
	SPDXID           string         `json:"SPDXID"`
	Checksums        []spdxChecksum `json:"checksums"`
	LicenseConcluded string         `json:"licenseConcluded"`
	CopyrightText    string         `json:"copyrightText"`
}
type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}
type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
	Comment  string   `json:"comment"`
}
type spdxDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	Packages          []spdxPackage      `json:"packages"`
	Files             []spdxFile         `json:"files,omitempty"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type binaryInfo struct {
	Name      string
	Size      int64
	SHA256    string
	GoVersion string
	MainPath  string
	Deps      []*debug.Module
	Vendored  bool // links internal/httpapi, which embeds the vendored browser libraries
}

type inventory struct {
	all       []*component
	perBinary map[string][]*component
}

var idUnsafe = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

func spdxID(prefix string, c *component) string {
	h := sha256.Sum256([]byte(c.key()))
	return "SPDXRef-" + prefix + "-" + idUnsafe.ReplaceAllString(c.Name, "-") + "-" + hex.EncodeToString(h[:4])
}

// collectInventory resolves every linked module, the Go toolchain and, for binaries that
// embed it, the vendored browser libraries. It refuses any component without a
// recognizable license file.
func collectInventory(ctx context.Context, run runner, goBinary string, env []string, repo string, bins []binaryInfo) (*inventory, error) {
	ge, e := readGoEnv(ctx, run, goBinary, env, repo)
	if e != nil {
		return nil, e
	}
	inv := &inventory{perBinary: map[string][]*component{}}
	byKey := map[string]*component{}
	add := func(bin string, c *component) {
		if existing, ok := byKey[c.key()]; ok {
			c = existing
		} else {
			byKey[c.key()] = c
		}
		for _, b := range c.Binaries {
			if b == bin {
				return
			}
		}
		c.Binaries = append(c.Binaries, bin)
		inv.perBinary[bin] = append(inv.perBinary[bin], c)
	}
	var vendored []*component
	for _, b := range bins {
		if ctx.Err() != nil {
			return nil, scFail("canceled")
		}
		std, ok := byKey[kindStdlib+"\x00go\x00"+b.GoVersion]
		if !ok {
			if std, e = stdlibComponent(ge, b.GoVersion); e != nil {
				return nil, e
			}
		}
		add(b.Name, std)
		for _, d := range b.Deps {
			path, version, sum := d.Path, d.Version, d.Sum
			if d.Replace != nil {
				if d.Replace.Version == "" {
					return nil, scFail("linked module %s uses a local replacement", d.Path)
				}
				path, version, sum = d.Replace.Path, d.Replace.Version, d.Replace.Sum
			}
			c, ok := byKey[kindModule+"\x00"+path+"\x00"+version]
			if !ok {
				if c, e = moduleComponent(ge, path, version, sum); e != nil {
					return nil, e
				}
			} else if c.Sum != sum {
				return nil, scFail("linked module %s %s has inconsistent h1 sums", path, version)
			}
			add(b.Name, c)
		}
		if b.Vendored {
			if vendored == nil {
				if vendored, e = vendoredComponents(repo); e != nil {
					return nil, e
				}
			}
			for _, c := range vendored {
				add(b.Name, c)
			}
		}
	}
	for _, c := range byKey {
		sort.Strings(c.Binaries)
		inv.all = append(inv.all, c)
	}
	sort.Slice(inv.all, func(i, j int) bool { return inv.all[i].key() < inv.all[j].key() })
	for _, list := range inv.perBinary {
		sort.Slice(list, func(i, j int) bool { return list[i].key() < list[j].key() })
	}
	return inv, nil
}

func licenseComment(c *component) string {
	ids := c.licenseIDs()
	s := "License file(s) recognized by heuristic text match, not legal review: " + strings.Join(ids, ", ") + "."
	if c.Comment != "" {
		s += " " + c.Comment
	}
	return s
}

// buildSBOM renders the deterministic SPDX 2.3 document for one shipped binary.
// licenseID is the project's own licence, recognized in the shipped LICENSE: it is the
// binary package's declared licence. The concluded licence stays NOASSERTION because
// the binary also links the components below under their own licences. A component's
// declared licence is NOASSERTION unless its provenance records one (noVNC: MPL-2.0).
func buildSBOM(version, commit, licenseID string, b binaryInfo, inv *inventory) ([]byte, error) {
	rootID := "SPDXRef-Package-" + idUnsafe.ReplaceAllString(b.Name, "-")
	doc := spdxDocument{
		SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT",
		Name: archiveBase(version) + "-" + b.Name,
		// A reserved .invalid host keeps the namespace unique per binary digest without
		// inventing a project domain; this is not a resolvable URL.
		DocumentNamespace: "https://spdx.invalid/" + product + "/" + version + "/" + b.Name + "/" + b.SHA256,
		CreationInfo: spdxCreationInfo{
			Created:  sbomCreated,
			Creators: []string{"Tool: " + product + "-release-build"},
			Comment:  "Generated from the Go build info embedded in the binary and from vendored-library provenance files in the clean source checkout at " + commit + ". The timestamp is a fixed epoch for reproducibility, not the build time. Licenses are not legal conclusions.",
		},
		Relationships: []spdxRelationship{{"SPDXRef-DOCUMENT", "DESCRIBES", rootID}},
	}
	doc.Packages = append(doc.Packages, spdxPackage{
		Name: "bin/" + b.Name, SPDXID: rootID, VersionInfo: version, DownloadLocation: noAssertion,
		Checksums:        []spdxChecksum{{"SHA256", b.SHA256}},
		LicenseConcluded: noAssertion, LicenseDeclared: licenseID, CopyrightText: noAssertion,
		SourceInfo: fmt.Sprintf("Go main module %s built from source commit %s with %s (CGO disabled, trimpath).", b.MainPath, commit, b.GoVersion),
		Comment:    fmt.Sprintf("Shipped binary, %d bytes. The project's own source is licensed %s (LICENSE and NOTICE at the archive root); the components below keep their own licences.", b.Size, licenseID),
	})
	for _, c := range inv.perBinary[b.Name] {
		id := spdxID("Component", c)
		p := spdxPackage{
			Name: c.Name, SPDXID: id, VersionInfo: c.Version, DownloadLocation: noAssertion, FilesAnalyzed: false,
			LicenseConcluded: noAssertion, LicenseDeclared: noAssertion, CopyrightText: noAssertion,
			Comment: licenseComment(c),
		}
		if c.Declared != "" {
			p.LicenseDeclared = c.Declared
		}
		if c.Source != "" {
			p.DownloadLocation = c.Source
		}
		if c.Sum != "" {
			p.SourceInfo = "Go module hash " + c.Sum + " (go.sum h1, verified against the module cache)."
		}
		if c.PURL != "" {
			p.ExternalRefs = []spdxExternalRef{{"PACKAGE-MANAGER", "purl", c.PURL}}
		}
		doc.Packages = append(doc.Packages, p)
		doc.Relationships = append(doc.Relationships, spdxRelationship{rootID, "STATIC_LINK", id})
		if c.Kind == kindVendored {
			doc.Relationships[len(doc.Relationships)-1].Type = "CONTAINS"
		}
		files := append([]vendoredFile(nil), c.Files...)
		sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
		for _, f := range files {
			fid := spdxID("File", &component{Kind: "file", Name: f.Path})
			doc.Files = append(doc.Files, spdxFile{FileName: "./" + f.Path, SPDXID: fid, Checksums: []spdxChecksum{{"SHA256", f.SHA256}}, LicenseConcluded: noAssertion, CopyrightText: noAssertion})
			doc.Relationships = append(doc.Relationships, spdxRelationship{id, "CONTAINS", fid})
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if e := enc.Encode(doc); e != nil {
		return nil, e
	}
	return buf.Bytes(), nil
}
