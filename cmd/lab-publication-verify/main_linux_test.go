package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestVerifiedLabDestinationBinding(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backend.json")
	f := publicationconfig.File{Role: "publisher", ReportAccessKeyIDSHA256: true, CredentialsFile: filepath.Join(dir, "unused.json"),
		Destination: publicationconfig.Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "publication-worker/service-split-123456abcdef", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}}
	write := func() {
		t.Helper()
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	var checked publicationconfig.File
	if err := read(path, &checked); err != nil || checked != f {
		t.Fatal("protected backend not preserved", err)
	}
	source := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: strings.Repeat("a", 32), SourceManifestSHA256: strings.Repeat("b", 64),
		Root: snapshotexport.DiskSpec{Bytes: 3, SHA256: strings.Repeat("c", 64)}, Data: snapshotexport.DiskSpec{Bytes: 3, SHA256: strings.Repeat("d", 64)}}
	p := machines.SnapshotPublication{State: "released", ProjectID: source.ProjectID, SnapshotID: source.SnapshotID, SourceManifestSHA256: source.SourceManifestSHA256, Source: source}
	for _, changed := range []bool{false, true} {
		if changed {
			f.Destination.Prefix = "publication-worker/service-split-abcdef123456"
			write()
		}
		actual, err := publicationconfig.ReadIdentity(path)
		if err != nil {
			t.Fatal(err)
		}
		// The publication agrees with the reopened destination in both cases.
		p.Backend = actual
		if err := validate(p, checked.Destination, actual); (err != nil) != changed {
			t.Fatal("incorrect destination binding", changed, err)
		}
	}
}
