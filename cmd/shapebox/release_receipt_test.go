package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

type receiptFile struct {
	path string
	mode int64
	data []byte
}

// signedReceiptRelease writes a signed release over files and returns the verify
// arguments and the signed manifest.
func signedReceiptRelease(t *testing.T, files []receiptFile) ([]string, release.Manifest) {
	t.Helper()
	return signedReceiptReleaseFormat(t, files, 1)
}

// signedReceiptReleaseFormat is signedReceiptRelease with an explicit manifest format.
func signedReceiptReleaseFormat(t *testing.T, files []receiptFile, format int) ([]string, release.Manifest) {
	t.Helper()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return signedReceiptReleaseKey(t, files, format, key)
}

// signedReceiptReleaseKey is signedReceiptReleaseFormat with an explicit signing key,
// so a fixed key gives the same receipt bytes on every run.
func signedReceiptReleaseKey(t *testing.T, files []receiptFile, format int, key ed25519.PrivateKey) ([]string, release.Manifest) {
	t.Helper()
	pub := key.Public().(ed25519.PublicKey)
	var e error
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	var entries []release.Entry
	for _, f := range files {
		if e = tw.WriteHeader(&tar.Header{Name: f.path, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}); e != nil {
			t.Fatal(e)
		}
		if _, e = tw.Write(f.data); e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(f.data)
		entries = append(entries, release.Entry{Path: f.path, Size: int64(len(f.data)), SHA256: hex.EncodeToString(sum[:]), Mode: uint32(f.mode)})
	}
	if e = tw.Close(); e != nil {
		t.Fatal(e)
	}
	if e = gz.Close(); e != nil {
		t.Fatal(e)
	}
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b.Bytes())
	m := release.Manifest{Format: format, Product: "agents-cloud", Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40), GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: release.KeyID(pub), Archive: release.Archive{Name: "release.tar.gz", Size: int64(b.Len()), SHA256: hex.EncodeToString(sum[:])}, Files: entries}
	raw, sig, e := release.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	paths := map[string][]byte{"manifest.json": raw, "manifest.sig": sig, "release.tar.gz": b.Bytes(), "trusted.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	for name, data := range paths {
		if e = os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return []string{"verify", "--manifest", filepath.Join(dir, "manifest.json"), "--signature", filepath.Join(dir, "manifest.sig"), "--archive", filepath.Join(dir, "release.tar.gz"), "--trusted-key", filepath.Join(dir, "trusted.pem"), "--version", "v1.2.3", "--os", "linux", "--arch", "amd64"}, m
}

// TestReleaseReceiptCompatIsOptional pins the receipt shape across slice U1 of
// docs/design/node-service-upgrade.md: a release without compat.json gets exactly the
// pre-U1 receipt (operation and manifest, no compat key), and a release with a record
// gets the same fields plus compat.
func TestReleaseReceiptCompatIsOptional(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node agent\n")}
	args, m := signedReceiptRelease(t, []receiptFile{agent})
	var out bytes.Buffer
	if e := releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	// The receipt type before U1, encoded the same way.
	var want bytes.Buffer
	if e := json.NewEncoder(&want).Encode(struct {
		Operation string           `json:"operation"`
		Manifest  release.Manifest `json:"manifest"`
	}{"verify", m}); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatalf("receipt of a release without a record changed:\n%s\nwant\n%s", out.Bytes(), want.Bytes())
	}

	record, e := release.CanonicalCompat(release.Compat{Version: 1, Release: "v1.2.3", SourceCommit: strings.Repeat("a", 40), CPMinSchemaVersion: 75, NodeRollbackFloor: "v1.2.0", PreflightDigestVersion: 2, SnapshotFormat: "fc-1.16", TransitionFrom: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	args, _ = signedReceiptRelease(t, []receiptFile{agent, {release.CompatPath, 0644, record}})
	out.Reset()
	if e = releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	var got struct {
		Operation string                `json:"operation"`
		Manifest  json.RawMessage       `json:"manifest"`
		Compat    *release.CompatRecord `json:"compat"`
	}
	if e = json.Unmarshal(out.Bytes(), &got); e != nil || got.Operation != "verify" || got.Compat == nil || got.Compat.Record.CPMinSchemaVersion != 75 {
		t.Fatalf("receipt with a record: %s (%v)", out.Bytes(), e)
	}
	sum := sha256.Sum256(record)
	if got.Compat.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("receipt compat digest", got.Compat.SHA256)
	}
}
