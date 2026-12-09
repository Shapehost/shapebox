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
// values were re-measured with that change (archive 5eafd1ed..., files 73ee9791...);
// nothing else in the archive moved. Release format 4 (rename slice R5) deliberately
// changed both again: bin/vmctl and sbom/vmctl.spdx.json became bin/shapebox and
// sbom/shapebox.spdx.json, and the SBOM document names and creator and the
// THIRD_PARTY_NOTICES header name shapebox. The values below were re-measured with
// that change. Releases already built keep verifying with their own tools: the
// verifier does not compare archives with this fixture.
const (
	preU1FixtureArchiveSHA256 = "03dbbd530dce4f0386e213ab2fbe7d30a8020b87425e2d58333abbe912cf0b53"
	preU1FixtureFilesSHA256   = "6d3c56ee9180be3c9e4a8742cdadd94875f4a872b1b52ab49bba10e14e434fc3"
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
