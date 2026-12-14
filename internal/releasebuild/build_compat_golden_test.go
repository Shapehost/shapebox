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
// that change. The on-host rename (rename slice R8) changed both once more: the
// shipped control-plane units and sysusers file are share/systemd/shapebox-* and
// share/sysusers.d/shapebox-control-plane.conf, with the renamed paths, account and
// descriptions inside. The M7-05 source URL changed only THIRD_PARTY_NOTICES
// in this fixture, which uses a synthetic NOTICE. Both hashes were remeasured.
// Existing releases keep verifying with their own tools. The verifier does
// not compare archives with this fixture.
const (
	preU1FixtureArchiveSHA256 = "f0ad40ee6c51cd600a68724ac38bbbda4586a116efb13b2075911cdd264db20d"
	preU1FixtureFilesSHA256   = "17ca8502466c49859df87f659371a6bd1a3418d38e496d4593bf63595313f913"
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
