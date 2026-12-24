package release

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// REL-11 (verifier part): a manifest requires one SBOM per binary that describes
// that binary by its signed digest.

var sbomBins = map[string][]byte{"node-agent": []byte("node agent binary\n"), "shapebox": []byte("shapebox binary\n")}

type sbomDoc struct {
	SPDXVersion   string        `json:"spdxVersion"`
	SPDXID        string        `json:"SPDXID"`
	Packages      []sbomPackage `json:"packages"`
	Relationships []sbomRel     `json:"relationships"`
}
type sbomPackage struct {
	Name        string      `json:"name"`
	SPDXID      string      `json:"SPDXID"`
	VersionInfo string      `json:"versionInfo,omitempty"`
	Checksums   []sbomCheck `json:"checksums,omitempty"`
}
type sbomCheck struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}
type sbomRel struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

// goodSBOM mirrors the shape release-build emits for one binary.
func goodSBOM(name string) sbomDoc {
	root := "SPDXRef-Package-" + name
	return sbomDoc{
		SPDXVersion: "SPDX-2.3", SPDXID: "SPDXRef-DOCUMENT",
		Packages: []sbomPackage{
			{Name: "bin/" + name, SPDXID: root, VersionInfo: "v1.2.3", Checksums: []sbomCheck{{"SHA256", digest(sbomBins[name])}}},
			{Name: "golang.org/x/sys", SPDXID: "SPDXRef-Component-sys", VersionInfo: "v0.30.0"},
		},
		Relationships: []sbomRel{{"SPDXRef-DOCUMENT", "DESCRIBES", root}, {root, "STATIC_LINK", "SPDXRef-Component-sys"}},
	}
}

func encodeSBOM(t *testing.T, d sbomDoc) []byte {
	t.Helper()
	b, e := json.MarshalIndent(d, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}

// sbomRelease builds a release over sbomBins and the licence files plus the given
// extra files (a nil value removes a file), with the given manifest format. raw signs
// without the canonical rules, so a manifest that Sign refuses still reaches the
// verifier.
func sbomRelease(t *testing.T, format int, extra map[string][]byte, modes map[string]int64, raw bool) fixture {
	t.Helper()
	all := map[string][]byte{}
	for n, b := range sbomBins {
		all["bin/"+n] = b
	}
	for p, b := range licenseFixtureFiles {
		all[p] = b
	}
	for p, b := range extra {
		if b == nil {
			delete(all, p)
		} else {
			all[p] = b
		}
	}
	var paths []string
	for p := range all {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var files []releaseFile
	for _, p := range paths {
		mode := int64(0644)
		if strings.HasPrefix(p, "bin/") {
			mode = 0755
		}
		if m, ok := modes[p]; ok {
			mode = m
		}
		files = append(files, releaseFile{p, mode, all[p]})
	}
	f := buildRelease(t, "v1.2.3", files, nil)
	f.m.Format = format
	if raw {
		signRaw(t, f, f.m)
	} else {
		f.sign(t)
	}
	return f
}

func goodSBOMFiles(t *testing.T) map[string][]byte {
	return map[string][]byte{"sbom/node-agent.spdx.json": encodeSBOM(t, goodSBOM("node-agent")), "sbom/shapebox.spdx.json": encodeSBOM(t, goodSBOM("shapebox"))}
}

func TestReleaseWithSBOMsVerifiesAndExtracts(t *testing.T) {
	f := sbomRelease(t, Format, goodSBOMFiles(t), nil, false)
	if m, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil || m.Format != Format {
		t.Fatal("format-4 release with SBOMs", e)
	}
	dest := filepath.Join(protectedTestParent(t), "release")
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(filepath.Join(dest, "sbom/shapebox.spdx.json")); e != nil || string(b) != string(goodSBOMFiles(t)["sbom/shapebox.spdx.json"]) {
		t.Fatal("extracted SBOM", e)
	}
}

func TestManifestRefusesMissingOrMalformedSBOMEntries(t *testing.T) {
	good := goodSBOMFiles(t)
	cases := map[string]struct {
		extra map[string][]byte
		modes map[string]int64
	}{
		"no_sbom":        {nil, nil},
		"one_missing":    {map[string][]byte{"sbom/shapebox.spdx.json": good["sbom/shapebox.spdx.json"]}, nil},
		"orphan":         {merge(good, map[string][]byte{"sbom/ghost.spdx.json": good["sbom/shapebox.spdx.json"]}), nil},
		"wrong_suffix":   {merge(good, map[string][]byte{"sbom/shapebox.spdx.json": nil, "sbom/shapebox.json": good["sbom/shapebox.spdx.json"]}), nil},
		"executable":     {good, map[string]int64{"sbom/shapebox.spdx.json": 0755}},
		"nested_bin":     {merge(good, map[string][]byte{"bin/x/y": []byte("y\n")}), nil},
		"no_binaries":    {map[string][]byte{"bin/node-agent": nil, "bin/shapebox": nil, "share/x": []byte("x\n")}, nil},
		"empty_sbom":     {merge(good, map[string][]byte{"sbom/shapebox.spdx.json": {}}), nil},
		"nested_sbom":    {merge(good, map[string][]byte{"sbom/shapebox.spdx.json": nil, "sbom/x/shapebox.spdx.json": good["sbom/shapebox.spdx.json"]}), nil},
		"empty_sbom_bin": {merge(good, map[string][]byte{"sbom/.spdx.json": good["sbom/shapebox.spdx.json"]}), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := sbomRelease(t, Format, c.extra, c.modes, true)
			if _, _, e := Sign(f.m, f.key); !errors.Is(e, ErrInvalid) {
				t.Fatal("Sign accepted a manifest without its SBOMs", e)
			}
			if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
				t.Fatal("release without its SBOMs verified", e)
			}
			parent := protectedTestParent(t)
			if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(e, ErrInvalid) {
				t.Fatal("release without its SBOMs extracted", e)
			}
			assertNothingPublished(t, parent)
		})
	}
	// An oversize SBOM entry is refused from the manifest alone.
	f := sbomRelease(t, Format, good, nil, false)
	m := f.m
	m.Files = append([]Entry(nil), m.Files...)
	for i := range m.Files {
		if m.Files[i].Path == "sbom/shapebox.spdx.json" {
			m.Files[i].Size = MaxSBOMBytes + 1
		}
	}
	if _, e := Canonical(m); !errors.Is(e, ErrInvalid) {
		t.Fatal("oversize SBOM entry accepted", e)
	}
}

func merge(a, b map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func TestRefusesSBOMNotDescribingItsBinary(t *testing.T) {
	cases := map[string]func(*sbomDoc){
		"other_digest":   func(d *sbomDoc) { d.Packages[0].Checksums[0].Value = digest(sbomBins["node-agent"]) },
		"other_binary":   func(d *sbomDoc) { d.Packages[0].Name = "bin/node-agent" },
		"unnamed_binary": func(d *sbomDoc) { d.Packages[0].Name = "shapebox" },
		"wrong_version":  func(d *sbomDoc) { d.Packages[0].VersionInfo = "v1.2.2" },
		"no_sha256":      func(d *sbomDoc) { d.Packages[0].Checksums[0].Algorithm = "SHA1" },
		"two_sha256": func(d *sbomDoc) {
			d.Packages[0].Checksums = append(d.Packages[0].Checksums, d.Packages[0].Checksums[0])
		},
		"no_describes": func(d *sbomDoc) { d.Relationships = d.Relationships[1:] },
		"two_describes": func(d *sbomDoc) {
			d.Relationships = append(d.Relationships, sbomRel{"SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Component-sys"})
		},
		"describes_twice":   func(d *sbomDoc) { d.Relationships = append(d.Relationships, d.Relationships[0]) },
		"describes_missing": func(d *sbomDoc) { d.Relationships[0].Related = "SPDXRef-Package-ghost" },
		"duplicate_root":    func(d *sbomDoc) { d.Packages = append(d.Packages, d.Packages[0]) },
		"second_bin_claim":  func(d *sbomDoc) { d.Packages[1].Name = "bin/node-agent" },
		"spdx_version":      func(d *sbomDoc) { d.SPDXVersion = "SPDX-2.2" },
		"document_id":       func(d *sbomDoc) { d.SPDXID = "SPDXRef-OTHER" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := goodSBOM("shapebox")
			mutate(&d)
			refuseSBOMBytes(t, encodeSBOM(t, d))
		})
	}
	t.Run("not_json", func(t *testing.T) { refuseSBOMBytes(t, []byte("not spdx\n")) })
	t.Run("trailing", func(t *testing.T) { refuseSBOMBytes(t, append(encodeSBOM(t, goodSBOM("shapebox")), []byte("{}\n")...)) })
}

// refuseSBOMBytes signs a release whose shapebox SBOM is b (signed and hash-consistent)
// and requires metadata verification, archive verification and extraction to refuse it.
func refuseSBOMBytes(t *testing.T, b []byte) {
	t.Helper()
	f, dir := stagedMetadata(t, map[string][]byte{"sbom/shapebox.spdx.json": b})
	rejectMetadata(t, t.Context(), f, dir, faultWant, ErrInvalid)
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
		t.Fatal("SBOM not describing its binary verified", e)
	}
	parent := protectedTestParent(t)
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(e, ErrInvalid) {
		t.Fatal("SBOM not describing its binary extracted", e)
	}
	assertNothingPublished(t, parent)
}

// A tampered SBOM in the archive, under an unchanged signed manifest, fails its
// signed digest.
func TestRefusesTamperedSBOM(t *testing.T) {
	good := goodSBOMFiles(t)
	f := sbomRelease(t, Format, good, nil, false)
	d := goodSBOM("shapebox")
	d.Packages[1].VersionInfo = "v0.30.1"
	tampered := sbomRelease(t, Format, merge(good, map[string][]byte{"sbom/shapebox.spdx.json": encodeSBOM(t, d)}), nil, false)
	b, e := os.ReadFile(tampered.ap)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.ap, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
		t.Fatal("tampered SBOM verified", e)
	}
	// Re-signing the archive digest alone still fails the per-file digest.
	m := f.m
	m.Archive = tampered.m.Archive
	signRaw(t, f, m)
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
		t.Fatal("tampered SBOM verified under a re-signed archive digest", e)
	}
	// checkSBOM itself refuses bytes that do not match the signed entry.
	var entry, bin Entry
	for _, x := range f.m.Files {
		switch x.Path {
		case "sbom/shapebox.spdx.json":
			entry = x
		case "bin/shapebox":
			bin = x
		}
	}
	if !checkSBOM(f.m, entry, bin, good["sbom/shapebox.spdx.json"]) || checkSBOM(f.m, entry, bin, encodeSBOM(t, d)) {
		t.Fatal("checkSBOM digest binding")
	}
}

func TestRefusesAmbiguousSignedSBOM(t *testing.T) {
	good := string(encodeSBOM(t, goodSBOM("shapebox")))
	for name, edit := range map[string][2]string{
		"null documentDescribes":      {`"packages":`, `"documentDescribes":null,"packages":`},
		"empty documentDescribes":     {`"packages":`, `"documentDescribes":[],"packages":`},
		"other described package":     {`"packages":`, `"documentDescribes":["SPDXRef-Component-sys"],"packages":`},
		"multiple described packages": {`"packages":`, `"documentDescribes":["SPDXRef-Package-shapebox","SPDXRef-Component-sys"],"packages":`},
		"inverse description":         {`"relationships": [`, `"relationships": [{"spdxElementId":"SPDXRef-Component-sys","relationshipType":"DESCRIBED_BY","relatedSpdxElement":"SPDXRef-DOCUMENT"},`},
		"duplicate document version":  {`"spdxVersion":`, `"spdxVersion":"SPDX-2.2","spdxVersion":`},
		"duplicate escaped name":      {`"name":`, `"n\u0061me":"bin/other","name":`},
		"duplicate checksum":          {`"checksumValue":`, `"checksumValue":"wrong","checksumValue":`},
		"wrong case":                  {`"versionInfo":`, `"VersionInfo":`},
		"invalid UTF-8":               {`"packages":`, "\"comment\":\"\xff\",\"packages\":"},
		"empty first relationship":    {`"relationships": [`, `"relationships": [{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":""},`},
		"file as binary":              {`"packages":`, `"files":[{"SPDXID":"SPDXRef-Package-shapebox"}],"packages":`},
		"snippet as binary":           {`"packages":`, `"snippets":[{"SPDXID":"SPDXRef-Package-shapebox"}],"packages":`},
		"file as document":            {`"packages":`, `"files":[{"SPDXID":"SPDXRef-DOCUMENT"}],"packages":`},
		"snippet as document":         {`"packages":`, `"snippets":[{"SPDXID":"SPDXRef-DOCUMENT"}],"packages":`},
		"component as document":       {"SPDXRef-Component-sys", "SPDXRef-DOCUMENT"},
		"document as binary":          {"SPDXRef-Package-shapebox", "SPDXRef-DOCUMENT"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.ReplaceAll(good, edit[0], edit[1])
			if doc == good {
				t.Fatal("fixture did not change")
			}
			refuseSBOMBytes(t, []byte(doc))
		})
	}
}

func TestMatchingSPDXDescriptions(t *testing.T) {
	doc := goodSBOM("shapebox")
	id := doc.Packages[0].SPDXID
	doc.Relationships = append(doc.Relationships, sbomRel{id, "DESCRIBED_BY", doc.SPDXID})
	body := strings.Replace(string(encodeSBOM(t, doc)), `"packages":`, `"files":[{"SPDXID":"SPDXRef-File"}],"snippets":[{"SPDXID":"SPDXRef-Snippet"}],"documentDescribes":["`+id+`"],"packages":`, 1)
	f, dir := stagedMetadata(t, map[string][]byte{"sbom/shapebox.spdx.json": []byte(body)})
	if _, err := VerifyMetadata(t.Context(), f.mp, f.sp, dir, f.pub, faultWant); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(t.Context(), f.mp, f.sp, f.ap, f.pub, faultWant); err != nil {
		t.Fatal(err)
	}
}
