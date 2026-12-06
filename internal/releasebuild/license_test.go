package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/release"
)

// REL-04 (owner decision G4, 2026-12-05: Apache-2.0). Every build ships the project's
// LICENSE and NOTICE at the archive root, declares the recognized licence for each
// shipped binary in its SBOM, declares MPL-2.0 for the embedded noVNC, keeps every
// other component NOASSERTION, and says so in THIRD_PARTY_NOTICES.

func sbomPackages(t *testing.T, raw []byte) map[string]spdxPackage {
	t.Helper()
	var doc spdxDocument
	if e := json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	out := map[string]spdxPackage{}
	for _, p := range doc.Packages {
		out[p.Name] = p
	}
	return out
}

func TestBuildShipsProjectLicenseAndDeclaresIt(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	got := extractVerified(t, o, a)
	covered := map[string]release.Entry{}
	for _, f := range readManifest(t, a.Manifest).Files {
		covered[f.Path] = f
	}
	for path, want := range map[string]string{release.LicensePath: fixtureProjectLicense, release.NoticePath: fixtureProjectNotice} {
		entry, ok := covered[path]
		if !ok || string(got[path]) != want || entry.Mode != 0644 || entry.SHA256 != digest([]byte(want)) || entry.Size != int64(len(want)) {
			t.Fatalf("%s not shipped verbatim as a signed 0644 entry: %+v", path, entry)
		}
	}
	for _, name := range names {
		pkgs := sbomPackages(t, got["sbom/"+name+".spdx.json"])
		root := pkgs["bin/"+name]
		if root.LicenseDeclared != "Apache-2.0" || root.LicenseConcluded != noAssertion || !strings.Contains(root.Comment, "licensed Apache-2.0 (LICENSE and NOTICE at the archive root)") {
			t.Fatalf("%s SBOM root package licence: %+v", name, root)
		}
		for pname, p := range pkgs {
			want := noAssertion
			if pname == "noVNC" {
				want = "MPL-2.0"
			}
			if pname != "bin/"+name && (p.LicenseDeclared != want || p.LicenseConcluded != noAssertion) {
				t.Fatalf("%s SBOM component %s licence declared %q concluded %q, want %q/%q", name, pname, p.LicenseDeclared, p.LicenseConcluded, want, noAssertion)
			}
		}
		if name == "control-plane" {
			if _, ok := pkgs["noVNC"]; !ok {
				t.Fatal("control-plane SBOM lacks noVNC")
			}
		}
	}
	notices := string(got[release.ThirdPartyNoticesPath])
	if strings.Contains(notices, "no license file") || !strings.Contains(notices, "The agents-cloud project itself is licensed under Apache-2.0: see LICENSE and NOTICE\nat the root of this archive.") || !strings.Contains(notices, "noVNC core/rfb.js (MPL-2.0)") {
		t.Fatalf("notices header:\n%s", notices[:min(len(notices), 1200)])
	}
}

// The project licence is read from the shipped LICENSE, not hardcoded.
func TestBuildDeclaresTheRecognizedProjectLicense(t *testing.T) {
	o, run := fixture(t)
	writeTree(t, o.Repository, map[string]string{"LICENSE": fixtureLicense})
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	got := extractVerified(t, o, a)
	if root := sbomPackages(t, got["sbom/vmctl.spdx.json"])["bin/vmctl"]; root.LicenseDeclared != "MIT" {
		t.Fatalf("declared %q, want the recognized MIT", root.LicenseDeclared)
	}
	if !strings.Contains(string(got[release.ThirdPartyNoticesPath]), "itself is licensed under MIT:") {
		t.Fatal("notices do not name the recognized licence")
	}
}

// noVNC is declared MPL-2.0 only when its licence file is recognized as MPL-2.0.
func TestBuildDeclaresNoVNCOnlyFromItsLicense(t *testing.T) {
	o, run := fixture(t)
	nv := filepath.Join(o.Repository, "internal", "httpapi", "vendor", "novnc")
	text := []byte(fixtureLicense)
	writeTree(t, nv, map[string]string{"LICENSE.txt": string(text)})
	raw, e := os.ReadFile(filepath.Join(nv, "provenance.json"))
	if e != nil {
		t.Fatal(e)
	}
	var prov map[string]any
	if e = json.Unmarshal(raw, &prov); e != nil {
		t.Fatal(e)
	}
	prov["files"].(map[string]any)["LICENSE.txt"] = sha(text)
	raw, _ = json.Marshal(prov)
	writeTree(t, nv, map[string]string{"provenance.json": string(raw)})
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	if p := sbomPackages(t, extractVerified(t, o, a)["sbom/control-plane.spdx.json"])["noVNC"]; p.LicenseDeclared != noAssertion {
		t.Fatalf("noVNC with an MIT licence file declared %q", p.LicenseDeclared)
	}
}

func TestBuildRefusesMissingOrInvalidProjectLicense(t *testing.T) {
	for _, kind := range []string{"no-license", "no-notice", "unrecognized-license", "empty-notice", "oversized-license", "symlink-license", "directory-notice"} {
		t.Run(kind, func(t *testing.T) {
			o, run := fixture(t)
			license, notice := filepath.Join(o.Repository, "LICENSE"), filepath.Join(o.Repository, "NOTICE")
			switch kind {
			case "no-license":
				os.Remove(license)
			case "no-notice":
				os.Remove(notice)
			case "unrecognized-license":
				os.WriteFile(license, []byte("All rights reserved.\n"), 0600)
			case "empty-notice":
				os.WriteFile(notice, nil, 0600)
			case "oversized-license":
				os.WriteFile(license, append([]byte(fixtureProjectLicense), make([]byte, maxPackagedBytes)...), 0600)
			case "symlink-license":
				outside := filepath.Join(filepath.Dir(o.Repository), "outside-LICENSE")
				os.WriteFile(outside, []byte(fixtureProjectLicense), 0600)
				os.Remove(license)
				os.Symlink(outside, license)
			case "directory-notice":
				os.Remove(notice)
				os.Mkdir(notice, 0700)
			}
			_, e := build(context.Background(), o, run)
			var sc *SupplyChainError
			if e == nil || !errors.As(e, &sc) {
				t.Fatalf("build accepted %s: %v", kind, e)
			}
			if _, st := os.Lstat(o.OutputDir); st == nil {
				t.Fatal("failed build left output directory")
			}
		})
	}
}

// -manifest-format 3 signs the same archive under a manifest the verifier accepts only
// with LICENSE, NOTICE and THIRD_PARTY_NOTICES; the archive bytes do not depend on the
// format.
func TestBuildManifestFormatLicenseVerifies(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	o3 := o
	o3.OutputDir += "-format3"
	o3.ManifestFormat = release.FormatLicense
	b, e := build(context.Background(), o3, run)
	if e != nil {
		t.Fatal(e)
	}
	if m := readManifest(t, b.Manifest); m.Format != release.FormatLicense {
		t.Fatal("manifest format", m.Format)
	}
	x, _ := os.ReadFile(a.Archive)
	y, _ := os.ReadFile(b.Archive)
	if !bytes.Equal(x, y) {
		t.Fatal("manifest format changed the archive bytes")
	}
	key, _, e := loadKey(o.SigningKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}
	if _, e = release.Verify(context.Background(), b.Manifest, b.Signature, b.Archive, key.Public().(ed25519.PublicKey), want); e != nil {
		t.Fatal("format-3 build does not verify", e)
	}
}

// The repository's own LICENSE is recognized as Apache-2.0, and NOTICE carries the
// MPL-2.0 source-availability statement for the patched noVNC file.
func TestRepositoryLicenseIsApacheAndNoticeRecordsNoVNC(t *testing.T) {
	license := repoFile(t, "LICENSE")
	if got := recognizeLicense([]byte(license)); got != "Apache-2.0" {
		t.Fatalf("repository LICENSE recognized as %q", got)
	}
	notice := repoFile(t, "NOTICE")
	for _, want := range []string{"Apache License, Version 2.0", "internal/httpapi/vendor/novnc/core/rfb.js", "Mozilla Public License 2.0"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("NOTICE lacks %q", want)
		}
	}
	for _, p := range projectLicenseFiles {
		st, e := os.Lstat(filepath.Join("..", "..", p.Source))
		if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxPackagedBytes || st.Size() > release.MaxLicenseFileBytes {
			t.Fatalf("%s is missing, linked or out of bounds", p.Source)
		}
	}
}
