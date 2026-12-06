package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"testing"

	"github.com/ccycv/agents-cloud/internal/release"
)

// REL-11: -manifest-format 2 signs the same archive under a format-2 manifest, which
// the verifier accepts only with every binary's SBOM describing that binary. Format 1
// stays selectable; the default is format 3 (TestBuildDefaultsToManifestFormatLicense).
// The archive bytes do not depend on the format (pinned by
// TestBuildWithoutCompatIsByteIdenticalToPreU1).
func TestBuildManifestFormatSBOMVerifies(t *testing.T) {
	o, run := fixture(t)
	o.ManifestFormat = 1
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	o2 := o
	o2.OutputDir += "-format2"
	o2.ManifestFormat = release.FormatSBOM
	b, e := build(context.Background(), o2, run)
	if e != nil {
		t.Fatal(e)
	}
	m1, m2 := readManifest(t, a.Manifest), readManifest(t, b.Manifest)
	if m1.Format != 1 || m2.Format != release.FormatSBOM {
		t.Fatal("manifest formats", m1.Format, m2.Format)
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
		t.Fatal("format-2 build does not verify", e)
	}
	o3 := o
	o3.OutputDir += "-format4"
	o3.ManifestFormat = release.FormatLicense + 1
	if _, e = build(context.Background(), o3, run); e == nil {
		t.Fatal("unsupported manifest format built")
	}
	if _, e = os.Stat(o3.OutputDir); !os.IsNotExist(e) {
		t.Fatal("refused format left output", e)
	}
}

// Owner decision 2026-12-06 (after the M5 track closed): a build that names no format
// signs manifest format 3, which the verifier accepts only with every SBOM and LICENSE,
// NOTICE and THIRD_PARTY_NOTICES. Format 1 still builds and verifies on request, under
// the same archive bytes, and the old manifest's signature does not carry over.
func TestBuildDefaultsToManifestFormatLicense(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	o1 := o
	o1.OutputDir += "-format1"
	o1.ManifestFormat = 1
	b, e := build(context.Background(), o1, run)
	if e != nil {
		t.Fatal(e)
	}
	m3, m1 := readManifest(t, a.Manifest), readManifest(t, b.Manifest)
	if m3.Format != release.FormatLicense || m1.Format != 1 {
		t.Fatal("manifest formats", m3.Format, m1.Format)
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
	pub := key.Public().(ed25519.PublicKey)
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}
	for _, r := range []Result{a, b} {
		if _, e = release.Verify(context.Background(), r.Manifest, r.Signature, r.Archive, pub, want); e != nil {
			t.Fatal("build does not verify", r.Manifest, e)
		}
	}
	// The format-1 signature does not cover the format-3 manifest.
	if _, e = release.Verify(context.Background(), a.Manifest, b.Signature, a.Archive, pub, want); e == nil {
		t.Fatal("format-1 signature verified the format-3 manifest")
	}
}
