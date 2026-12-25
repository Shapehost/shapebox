package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

func TestReleaseMetadataWithoutArchive(t *testing.T) {
	const service = "share/systemd/shapebox-control-plane.service"
	files := completeReceiptFiles([]receiptFile{
		{"bin/node-agent", 0755, []byte("node agent\n")},
		{service, 0644, []byte("[Unit]\n")},
	})
	args, m := signedReceiptRelease(t, files)
	dir := filepath.Join(filepath.Dir(args[2]), "metadata")
	for _, f := range files {
		if strings.HasPrefix(f.path, "bin/") || f.path == service {
			continue
		}
		path := filepath.Join(dir, f.path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, f.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(args[6]); err != nil {
		t.Fatal(err)
	}
	args[0], args[5], args[6] = "verify-metadata", "--metadata-dir", dir
	var out bytes.Buffer
	if err := run(append([]string{"release"}, args...), &out); err != nil {
		t.Fatal(err)
	}
	checkReleaseReviewPins(t, args, m.SourceCommit, m.Archive.SHA256, out.Bytes())
	var got struct {
		Operation       string          `json:"operation"`
		ArchiveVerified *bool           `json:"archive_verified"`
		KeyID           string          `json:"key_id"`
		Files           []release.Entry `json:"files"`
		Manifest        json.RawMessage `json:"manifest"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Operation != "verify-metadata" || got.ArchiveVerified == nil || *got.ArchiveVerified || got.KeyID != m.KeyID || len(got.Files) != 4 || got.Manifest != nil {
		t.Fatalf("unexpected metadata receipt: %v %s", err, out.String())
	}
	for _, f := range got.Files {
		if strings.HasPrefix(f.Path, "bin/") || f.Path == service {
			t.Fatal("payload reported as verified")
		}
	}
	refuse := func(a []string) {
		t.Helper()
		out.Reset()
		if err := releaseCommand(a, &out); err == nil || out.Len() != 0 {
			t.Fatalf("expected refusal without receipt for %s", a[0])
		}
	}
	for _, flag := range []string{"--archive", "--destination", "--min-security-epoch"} {
		refuse(append(args, flag, "1"))
	}
	for _, op := range []string{"verify", "extract"} {
		refuse(append([]string{op}, args[1:]...))
	}
	for i := 1; i < len(args); i += 2 {
		without := append([]string(nil), args[:i]...)
		refuse(append(without, args[i+2:]...))
	}
	if err := os.WriteFile(filepath.Join(dir, release.NoticePath), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse(args)
}
