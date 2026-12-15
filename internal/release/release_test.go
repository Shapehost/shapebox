package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type fixture struct {
	m          Manifest
	pub        ed25519.PublicKey
	key        ed25519.PrivateKey
	mp, sp, ap string
	payload    []byte
}

// releaseBinary is the one binary of releaseFixture.
const releaseBinary = "bin/shapebox"

// releaseFixture is a signed format-4 release at v1.2.3 whose one binary,
// releaseBinary, carries payload; its SBOM and the licence files complete it.
// mutate, if set, changes the tar header of releaseBinary only.
func releaseFixture(t *testing.T, mutate func(*tar.Header)) fixture {
	return releaseFixtureAt(t, "v1.2.3", mutate)
}

func releaseFixtureAt(t *testing.T, version string, mutate func(*tar.Header)) fixture {
	t.Helper()
	payload := bytes.Repeat([]byte("bounded release\n"), 5000)
	f := buildRelease(t, version, format4Files(t, version, []releaseFile{{releaseBinary, 0755, payload}}), mutate)
	f.payload = payload
	f.sign(t)
	return f
}

// binIndex is the index of releaseBinary in the manifest's file list.
func (f fixture) binIndex(t *testing.T) int {
	t.Helper()
	for i, e := range f.m.Files {
		if e.Path == releaseBinary {
			return i
		}
	}
	t.Fatal("fixture has no", releaseBinary)
	return -1
}
func (f fixture) sign(t *testing.T) {
	t.Helper()
	b, s, e := Sign(f.m, f.key)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.mp, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.sp, s, 0600); e != nil {
		t.Fatal(e)
	}
}
func (f fixture) verify() error {
	_, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"})
	return e
}
func TestVerifyAuthenticatedCanonicalArchive(t *testing.T) {
	f := releaseFixture(t, nil)
	if e := f.verify(); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"manifest", "signature", "archive", "duplicate", "unknown", "expectation"} {
		t.Run(kind, func(t *testing.T) {
			g := releaseFixture(t, nil)
			switch kind {
			case "manifest":
				b, _ := os.ReadFile(g.mp)
				b = append([]byte(" "), b...)
				os.WriteFile(g.mp, b, 0600)
			case "signature":
				os.WriteFile(g.sp, make([]byte, 64), 0600)
			case "archive":
				b, _ := os.ReadFile(g.ap)
				b[len(b)/2] ^= 1
				os.WriteFile(g.ap, b, 0600)
			case "duplicate":
				b, _ := os.ReadFile(g.mp)
				b = bytes.Replace(b, []byte(`{"format":4,`), []byte(`{"format":4,"format":4,`), 1)
				os.WriteFile(g.mp, b, 0600)
			case "unknown":
				b, _ := os.ReadFile(g.mp)
				b = bytes.Replace(b, []byte(`{"format":4,`), []byte(`{"extra":1,"format":4,`), 1)
				os.WriteFile(g.mp, b, 0600)
			case "expectation":
				_, e := Verify(context.Background(), g.mp, g.sp, g.ap, g.pub, Expectation{Version: "v1.2.4", OS: "linux", Arch: "amd64"})
				if e == nil {
					t.Fatal("wrong version accepted")
				}
				return
			}
			if g.verify() == nil {
				t.Fatal("tamper accepted")
			}
		})
	}
}
func TestSignedArchiveStillRejectsUnsafeTar(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "traversal", "unlisted", "mode", "uid", "pax", "gnu"} {
		t.Run(kind, func(t *testing.T) {
			f := releaseFixture(t, func(h *tar.Header) {
				switch kind {
				case "symlink":
					h.Typeflag = tar.TypeSymlink
					h.Linkname = "outside"
					h.Size = 0
				case "hardlink":
					h.Typeflag = tar.TypeLink
					h.Linkname = "outside"
					h.Size = 0
				case "traversal":
					h.Name = "../shapebox"
				case "unlisted":
					h.Name = "different"
				case "mode":
					h.Mode = 04755
				case "uid":
					h.Uid = 1
				case "pax":
					h.Format = tar.FormatPAX
					h.PAXRecords = map[string]string{"comment": "extension"}
				case "gnu":
					h.Format = tar.FormatGNU
				}
			})
			if f.verify() == nil {
				t.Fatal("unsafe signed archive accepted")
			}
		})
	}
}
func TestCanonicalBoundsAndPaths(t *testing.T) {
	f := releaseFixture(t, nil)
	bin := f.binIndex(t)
	for _, p := range []string{"../shapebox", "/shapebox", "bin//shapebox", "bin/./shapebox", "bin/../shapebox", "bin\\shapebox", "é"} {
		m := f.m
		m.Files = append([]Entry(nil), f.m.Files...)
		m.Files[bin].Path = p
		if _, e := Canonical(m); e == nil {
			t.Fatal("unsafe path", p)
		}
	}
	for _, v := range []string{"1.2.3", "v01.2.3", "v1.2.3-01", "v1.2"} {
		m := f.m
		m.Version = v
		if _, e := Canonical(m); e == nil {
			t.Fatal("nonsemver", v)
		}
	}
	m := f.m
	m.Archive.Size = MaxArchiveBytes + 1
	if _, e := Canonical(m); e == nil {
		t.Fatal("archive bound")
	}
	m = f.m
	m.Files = append([]Entry(nil), m.Files...)
	m.Files[bin].Size = MaxFileBytes + 1
	if _, e := Canonical(m); e == nil {
		t.Fatal("file bound")
	}
}
func protectedTestParent(t *testing.T) string {
	t.Helper()
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	p, e := os.MkdirTemp(home, ".release-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(p) })
	return p
}
func TestExtractionNewDestinationCancellationAndCleanup(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, dest); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dest, releaseBinary))
	if e != nil || !bytes.Equal(b, f.payload) {
		t.Fatal("file mismatch", e)
	}
	if _, e = Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, dest); e == nil {
		t.Fatal("replaced destination")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = Extract(ctx, f.mp, f.sp, f.ap, f.pub, want, filepath.Join(parent, "cancel")); e == nil {
		t.Fatal("ignored cancel")
	}
	bad := releaseFixture(t, func(h *tar.Header) { h.Uid = 1 })
	if _, e = Extract(context.Background(), bad.mp, bad.sp, bad.ap, bad.pub, want, filepath.Join(parent, "bad")); e == nil {
		t.Fatal("unsafe extraction")
	}
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 1 || entries[0].Name() != "release" {
		t.Fatal("staging leaked", e)
	}
}
func TestKeysRequireProtectedRegularCorrectPEM(t *testing.T) {
	f := releaseFixture(t, nil)
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	private := filepath.Join(dir, "key.pem")
	public := filepath.Join(dir, "pub.pem")
	der, e := x509.MarshalPKCS8PrivateKey(f.key)
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
	der, e = x509.MarshalPKIXPublicKey(f.pub)
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(public, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0644)
	if _, e = ReadSigningKey(private); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadTrustedKey(public); e != nil {
		t.Fatal(e)
	}
	os.Chmod(private, 0644)
	if _, e = ReadSigningKey(private); e == nil {
		t.Fatal("public private key")
	}
	link := filepath.Join(dir, "link")
	os.Symlink(public, link)
	if _, e = ReadTrustedKey(link); e == nil {
		t.Fatal("symlink key")
	}
	os.Chmod(public, 0666)
	if _, e = ReadTrustedKey(public); e == nil {
		t.Fatal("writable trust key")
	}
}

func TestSignedTruncationExtraStreamAndFileMismatch(t *testing.T) {
	for _, kind := range []string{"truncated", "extra_gzip", "file_hash", "file_size"} {
		t.Run(kind, func(t *testing.T) {
			f := releaseFixture(t, nil)
			switch kind {
			case "truncated", "extra_gzip":
				b, e := os.ReadFile(f.ap)
				if e != nil {
					t.Fatal(e)
				}
				if kind == "truncated" {
					b = b[:len(b)-7]
				} else {
					var extra bytes.Buffer
					g := gzip.NewWriter(&extra)
					if _, e = g.Write([]byte("hidden second stream")); e != nil {
						t.Fatal(e)
					}
					if e = g.Close(); e != nil {
						t.Fatal(e)
					}
					b = append(b, extra.Bytes()...)
				}
				if e = os.WriteFile(f.ap, b, 0600); e != nil {
					t.Fatal(e)
				}
				f.m.Archive.Size = int64(len(b))
				f.m.Archive.SHA256 = digest(b)
			case "file_hash":
				f.m.Files[f.binIndex(t)].SHA256 = strings.Repeat("0", 64)
			case "file_size":
				f.m.Files[f.binIndex(t)].Size++
			}
			f.sign(t)
			if f.verify() == nil {
				t.Fatal("signed malformed content accepted")
			}
		})
	}
}

func TestExtractionRefusesSymlinkDestinationAndUnsafeParent(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	outside := filepath.Join(parent, "existing")
	if e := os.Mkdir(outside, 0700); e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(parent, "release")
	if e := os.Symlink(outside, dest); e != nil {
		t.Fatal(e)
	}
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, dest); e == nil {
		t.Fatal("symlink destination replaced")
	}
	target, e := os.Readlink(dest)
	if e != nil || target != outside {
		t.Fatal("destination changed")
	}
	entries, e := os.ReadDir(outside)
	if e != nil || len(entries) != 0 {
		t.Fatal("outside destination written")
	}
	if e = os.Chmod(parent, 0777); e != nil {
		t.Fatal(e)
	}
	defer os.Chmod(parent, 0700)
	if _, e = Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, filepath.Join(parent, "new")); e == nil {
		t.Fatal("writable ancestor accepted")
	}
}

func TestCanonicalSemVerBuildMetadataArchive(t *testing.T) {
	f := releaseFixture(t, nil)
	f.m.Version = "v1.2.3+lab.1"
	f.m.Archive.Name = "shapebox-v1.2.3+lab.1-linux-amd64.tar.gz"
	if _, err := Canonical(f.m); err != nil {
		t.Fatal("valid SemVer archive rejected", err)
	}
	f.m.Archive.Name = "../shapebox-v1.2.3+lab.1-linux-amd64.tar.gz"
	if _, err := Canonical(f.m); err == nil {
		t.Fatal("metadata archive traversal accepted")
	}
}

func TestVerifiedArchivePinsOpenedFileAcrossPathReplacement(t *testing.T) {
	f := releaseFixture(t, nil)
	m, opened, _, err := verifiedArchive(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	replacement := f.ap + ".replacement"
	if err = os.WriteFile(replacement, []byte("untrusted replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(replacement, f.ap); err != nil {
		t.Fatal(err)
	}
	var actual bytes.Buffer
	if err = unpack(context.Background(), opened, m, func(entry Entry, r io.Reader) error {
		if entry.Path != releaseBinary {
			_, e := io.Copy(io.Discard, r)
			return e
		}
		_, e := io.Copy(&actual, r)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual.Bytes(), f.payload) {
		t.Fatal("opened archive followed replaced pathname")
	}
	if f.verify() == nil {
		t.Fatal("new verification accepted replacement")
	}
}

func TestVerifiedArchiveRejectsInPlaceMutationBeforeUnpack(t *testing.T) {
	f := releaseFixture(t, nil)
	m, opened, _, err := verifiedArchive(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	writer, err := os.OpenFile(f.ap, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// gzip XFL is informational: changing it preserves decompression and every
	// payload hash. Only the second compressed-content hash detects this mutation.
	if _, err = writer.WriteAt([]byte{1}, 8); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	if err = writer.Sync(); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = unpack(context.Background(), opened, m, nil); err == nil {
		t.Fatal("in-place compressed mutation accepted")
	}
}

func TestUnpackCancellationAfterFirstFileStopsFurtherPayload(t *testing.T) {
	payload := bytes.Repeat([]byte("bounded release\n"), 5000)
	f := multiFileFixture(t, []releaseFile{{"bin/first", 0755, payload}, {"bin/second", 0755, payload}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, opened, _, err := verifiedArchive(ctx, f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	var after int64
	cancelled := false
	err = unpack(ctx, opened, m, func(entry Entry, r io.Reader) error {
		n, e := io.Copy(io.Discard, r)
		if cancelled {
			after += n
		}
		if entry.Path == "bin/first" {
			if e != nil || n != int64(len(payload)) {
				t.Fatal("first binary incomplete", e)
			}
			cancel()
			cancelled = true
		}
		return e
	})
	if err == nil || !cancelled || after != 0 {
		t.Fatal("cancellation allowed subsequent file payload", err, cancelled, after)
	}
}
