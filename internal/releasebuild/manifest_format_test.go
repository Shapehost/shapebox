package releasebuild

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// Rename slice R5 (docs/design/rename-shapebox.md §4.3.2, owner answer Q6): every
// build signs manifest format 4, product shapebox, under the shapebox release domain,
// with shapebox-<version>-linux-amd64 names, bin/shapebox and the <base>.shapebox
// companion. 0 and 4 are the only accepted -manifest-format values; formats 1-3 are
// pre-rename agents-cloud releases, built at a pre-rename commit.
func TestBuildSignsFormat4ShapeboxRelease(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	base := "shapebox-" + o.Version + "-linux-amd64"
	for got, want := range map[string]string{a.Archive: base + ".tar.gz", a.Manifest: base + ".manifest.json", a.Signature: base + ".manifest.sig", a.Companion: base + ".shapebox"} {
		if filepath.Base(got) != want {
			t.Fatalf("output %s, want %s", got, want)
		}
	}
	m := readManifest(t, a.Manifest)
	if m.Format != 4 || release.Format != 4 || m.Product != "shapebox" || m.Archive.Name != base+".tar.gz" {
		t.Fatalf("manifest format %d product %q archive %q", m.Format, m.Product, m.Archive.Name)
	}
	paths := map[string]release.Entry{}
	for _, f := range m.Files {
		paths[f.Path] = f
		if strings.Contains(f.Path, "vmctl") {
			t.Fatal("format-4 archive still names vmctl:", f.Path)
		}
	}
	shapebox, ok := paths["bin/shapebox"]
	if _, sbom := paths["sbom/shapebox.spdx.json"]; !ok || !sbom {
		t.Fatal("bin/shapebox or its SBOM missing", paths)
	}
	companion, e := os.ReadFile(a.Companion)
	if e != nil || digest(companion) != shapebox.SHA256 || int64(len(companion)) != shapebox.Size {
		t.Fatal("companion is not the signed bin/shapebox", e)
	}
	key, _, e := loadKey(o.SigningKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}
	if _, e = release.Verify(context.Background(), a.Manifest, a.Signature, a.Archive, key.Public().(ed25519.PublicKey), want); e != nil {
		t.Fatal("format-4 build does not verify", e)
	}
	// The signature is over the shapebox domain: the bytes signed under the frozen
	// agents-cloud domain would not verify.
	raw, e := os.ReadFile(a.Manifest)
	if e != nil {
		t.Fatal(e)
	}
	sig, e := os.ReadFile(a.Signature)
	if e != nil {
		t.Fatal(e)
	}
	pub := key.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, append([]byte("shapebox/release-manifest/v1\x00"), raw...), sig) || ed25519.Verify(pub, append([]byte("agents-cloud/release-manifest/v1\x00"), raw...), sig) {
		t.Fatal("signature domain is not shapebox/release-manifest/v1")
	}
	explicit := o
	explicit.OutputDir += "-explicit"
	explicit.ManifestFormat = release.Format
	if _, e = build(context.Background(), explicit, run); e != nil {
		t.Fatal("explicit format 4", e)
	}
}

func TestBuildRefusesPreRenameManifestFormats(t *testing.T) {
	o, run := fixture(t)
	for _, format := range []int{1, 2, 3, 5, -1} {
		r := o
		r.OutputDir += "-refused"
		r.ManifestFormat = format
		if _, e := build(context.Background(), r, run); e == nil || !strings.Contains(e.Error(), "unsupported manifest format") {
			t.Fatal("format", format, "built:", e)
		}
		if _, e := os.Stat(r.OutputDir); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("refused format left output", e)
		}
	}
}
