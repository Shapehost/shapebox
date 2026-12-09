//go:build linux

package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// TestSEC16HostileEntryPathsRefusedByExtract signs (with the trusted key) a
// manifest that adds one entry whose path is a hostile component, alone or inside a
// directory, to an otherwise complete format-4 release, and calls Extract through
// its public function: it must refuse with ErrInvalid and create nothing beside the
// destination. A hostile bin/<c> also gets its sbom/<c>.spdx.json, so the SBOM rule
// is satisfied and only path validation can refuse.
func TestSEC16HostileEntryPathsRefusedByExtract(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	before := hostpathtest.Snapshot(t, parent)
	base := format4Files(t, "v1.2.3", []releaseFile{{releaseBinary, 0o755, f.payload}})
	for _, c := range hostpathtest.Components() {
		for _, p := range []string{c.Value, "bin/" + c.Value, c.Value + "/shapebox"} {
			if sec16SafeRelative(p) {
				continue // a legitimate multi-component release path
			}
			if !sec16Release(t, f, base, p) {
				continue // not representable in a tar header at all
			}
			if _, err := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, filepath.Join(parent, "release")); !errors.Is(err, ErrInvalid) {
				t.Errorf("Extract with entry path %s %q = %v, want ErrInvalid", c.Name, p, err)
			}
			if d := hostpathtest.Diff(before, hostpathtest.Snapshot(t, parent)); d != "" {
				t.Fatalf("%s %q: %s", c.Name, p, d)
			}
		}
	}
}

// sec16Release rewrites f's archive, manifest and signature (with the trusted key)
// for base plus one entry at path p, and, for p = bin/<c>, its SBOM. It reports false
// if a path cannot be written in a tar header at all.
func sec16Release(t *testing.T, f fixture, base []releaseFile, p string) bool {
	t.Helper()
	files := append([]releaseFile(nil), base...)
	files = append(files, releaseFile{p, 0o755, f.payload})
	if name, ok := strings.CutPrefix(p, "bin/"); ok {
		files = append(files, releaseFile{"sbom/" + name + ".spdx.json", 0o644, sbomFor(t, name, f.payload, "v1.2.3")})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	// The archive carries the same name, so only path validation can refuse (not an
	// unlisted-file mismatch).
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	var entries []Entry
	for _, rf := range files {
		h := &tar.Header{Name: rf.path, Mode: rf.mode, Size: int64(len(rf.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		if tw.WriteHeader(h) != nil {
			h.Format = tar.FormatPAX
			if tw.WriteHeader(h) != nil {
				return false
			}
		}
		if _, err := tw.Write(rf.data); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, Entry{Path: rf.path, Size: int64(len(rf.data)), SHA256: digest(rf.data), Mode: uint32(rf.mode)})
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ap, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	m := f.m
	m.Archive = Archive{Name: "release.tar.gz", Size: int64(b.Len()), SHA256: digest(b.Bytes())}
	m.Files = entries
	// Canonical's encoding without its validation: json.Marshal plus a newline, so
	// decodeCanonical's byte comparison is not what refuses.
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err = os.WriteFile(f.mp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.sp, ed25519.Sign(f.key, append([]byte(domain), raw...)), 0o600); err != nil {
		t.Fatal(err)
	}
	return true
}

// sec16SafeRelative is the test's own oracle, independent of validPath: a
// release path of at most 100 bytes over [A-Za-z0-9._+-] and '/', every
// component of which hostpath.Component accepts.
func sec16SafeRelative(p string) bool {
	if len(p) == 0 || len(p) > 100 {
		return false
	}
	for _, b := range []byte(p) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("._+-/", b) >= 0) {
			return false
		}
	}
	for _, c := range strings.Split(p, "/") {
		if hostpath.Component(c) != nil {
			return false
		}
	}
	return true
}

// TestSEC16HostileEntryControlExtracts builds the archive and manifest the
// way the hostile cases do, with safe paths of each shape, and shows Extract accepts
// them: the refusals above are the path's.
func TestSEC16HostileEntryControlExtracts(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	base := format4Files(t, "v1.2.3", []releaseFile{{releaseBinary, 0o755, f.payload}})
	for i, p := range []string{"extra", "bin/extra", "extra/shapebox"} {
		if !sec16SafeRelative(p) || !sec16Release(t, f, base, p) {
			t.Fatal("control path", p)
		}
		if _, err := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}, filepath.Join(parent, "release"+strconv.Itoa(i))); err != nil {
			t.Fatal(p, err)
		}
	}
}
