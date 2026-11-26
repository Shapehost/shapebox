package releasebuild

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// preU1FixtureArchiveSHA256 and preU1FixtureFilesSHA256 were measured by this test at
// the base commit before slice U1 (codex/network-retention-integration 77efd647, with
// only this file added). A build without -compat must keep producing exactly those
// archive bytes and that signed file list, so older-format releases are unchanged.
const (
	preU1FixtureArchiveSHA256 = "a38333afe3785ddd720ddcbaf554ab78cea51e8266dbbc241a3b5a75f54b0d44"
	preU1FixtureFilesSHA256   = "b45fd998df1f6fd656e32e7ed202e0a702c05a9d85e6aee6f5c236c8989a924a"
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
