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
// the verifier accepts only with every binary's SBOM describing that binary. The
// default stays format 1 (pinned byte-identical by TestBuildWithoutCompatIsByteIdenticalToPreU1).
func TestBuildManifestFormatSBOMVerifies(t *testing.T) {
	o, run := fixture(t)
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
