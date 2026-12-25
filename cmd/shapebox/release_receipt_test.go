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
	"sort"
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

// receiptLicenseFiles are LICENSE, NOTICE and THIRD_PARTY_NOTICES as a format-4
// release must ship them.
var receiptLicenseFiles = []receiptFile{
	{release.LicensePath, 0644, []byte("Apache License\nVersion 2.0, January 2004\n")},
	{release.NoticePath, 0644, []byte("shapebox\n")},
	{release.ThirdPartyNoticesPath, 0644, []byte("THIRD-PARTY NOTICES\n")},
}

// completeReceiptFiles adds what a format-4 manifest requires to files: an SBOM for
// every bin/<name> that has none, and the licence files. The result is in manifest
// (path) order.
func completeReceiptFiles(files []receiptFile) []receiptFile {
	have := map[string]bool{}
	for _, f := range files {
		have[f.path] = true
	}
	out := append([]receiptFile(nil), files...)
	for _, f := range files {
		if name, ok := strings.CutPrefix(f.path, "bin/"); ok && !have["sbom/"+name+".spdx.json"] {
			out = append(out, receiptFile{"sbom/" + name + ".spdx.json", 0644, receiptSBOM(f.data, name)})
		}
	}
	for _, f := range receiptLicenseFiles {
		if !have[f.path] {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// signedReceiptRelease writes a signed format-4 release over files, completed by
// completeReceiptFiles, and returns the verify arguments and the signed manifest.
func signedReceiptRelease(t *testing.T, files []receiptFile) ([]string, release.Manifest) {
	t.Helper()
	return signedReceiptReleaseFormat(t, completeReceiptFiles(files), release.Format)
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
// so a fixed key gives the same receipt bytes on every run. files are archived as
// given, and the manifest is signed with release.Sign.
func signedReceiptReleaseKey(t *testing.T, files []receiptFile, format int, key ed25519.PrivateKey) ([]string, release.Manifest) {
	t.Helper()
	args, m := unsignedReceiptRelease(t, files, format, key)
	raw, sig, e := release.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(args[2], raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(args[4], sig, 0600); e != nil {
		t.Fatal(e)
	}
	return args, m
}

// unsignedReceiptRelease writes the archive over files, as given, and the trusted
// public key of key, and returns the verify arguments and the manifest, which it does
// not write.
func unsignedReceiptRelease(t *testing.T, files []receiptFile, format int, key ed25519.PrivateKey) ([]string, release.Manifest) {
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
	m := release.Manifest{Format: format, Product: release.Product, Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40), GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: release.KeyID(pub), Archive: release.Archive{Name: "release.tar.gz", Size: int64(b.Len()), SHA256: hex.EncodeToString(sum[:])}, Files: entries}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	paths := map[string][]byte{"release.tar.gz": b.Bytes(), "trusted.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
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
	checkReleaseReviewPins(t, args, m.SourceCommit, m.Archive.SHA256, out.Bytes())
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
