package releasebuild

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// preU1FixtureArchiveSHA256 and preU1FixtureFilesSHA256 were first measured by this
// test at the base commit before slice U1 (codex/network-retention-integration
// 77efd647, with only this file added: archive a38333af..., files b45fd998...). A build
// without -compat must keep producing exactly those archive bytes and that signed file
// list. REL-04 (owner decision G4, 2026-12-05) deliberately changed both: every archive
// now ships LICENSE and NOTICE, and the SBOMs and notices name the project licence. The
// values below were re-measured with that change; nothing else in the archive moved.
// Releases already built keep verifying: the verifier does not compare archives with
// this fixture.
const (
	preU1FixtureArchiveSHA256 = "5eafd1edb2f1ab6d2f426db726785e41c0c282b9571605db0e55bb67eca79ba8"
	preU1FixtureFilesSHA256   = "73ee9791c35fae1b920945b8913cfb20378be4dc441a5c1fbaf071926fcfe1ee"
)

func TestBuildWithoutCompatIsByteIdenticalToPreU1(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	archive, e := os.ReadFile(a.Archive)
	if e != nil {
		t.Fatal(e)
	}
	files, e := json.Marshal(readManifest(t, a.Manifest).Files)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("archive %s files %s", sha(archive), sha(files))
	if sha(archive) != preU1FixtureArchiveSHA256 || sha(files) != preU1FixtureFilesSHA256 {
		t.Fatalf("build without -compat differs from the pre-U1 build: archive %s files %s", sha(archive), sha(files))
	}
}
