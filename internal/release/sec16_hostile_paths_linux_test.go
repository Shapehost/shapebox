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
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// TestSEC16HostileEntryPathsRefusedByExtract signs (with the trusted key) a
// manifest whose file path is a hostile component, alone or inside a
// directory, and calls Extract through its public function: it must refuse
// with ErrInvalid and create nothing beside the destination.
func TestSEC16HostileEntryPathsRefusedByExtract(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	before := hostpathtest.Snapshot(t, parent)
	for _, c := range hostpathtest.Components() {
		for _, p := range []string{c.Value, "bin/" + c.Value, c.Value + "/vmctl"} {
			if sec16SafeRelative(p) {
				continue // a legitimate multi-component release path
			}
			// The archive's only entry carries the same hostile name, so only
			// path validation can refuse (not an unlisted-file mismatch).
			var b bytes.Buffer
			gz := gzip.NewWriter(&b)
			tw := tar.NewWriter(gz)
			h := &tar.Header{Name: p, Mode: 0o755, Size: int64(len(f.payload)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
			if tw.WriteHeader(h) != nil {
				h.Format = tar.FormatPAX
				tw = tar.NewWriter(gz)
				if tw.WriteHeader(h) != nil {
					continue // not representable in a tar header at all
				}
			}
			if _, err := tw.Write(f.payload); err != nil {
				t.Fatal(err)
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
			m.Files = []Entry{{Path: p, Size: int64(len(f.payload)), SHA256: digest(f.payload), Mode: 0o755}}
			// Canonical's encoding without its validation: json.Marshal plus a
			// newline, so decodeCanonical's byte comparison is not what refuses.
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
			if _, err = Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, want, filepath.Join(parent, "release")); !errors.Is(err, ErrInvalid) {
				t.Errorf("Extract with entry path %s %q = %v, want ErrInvalid", c.Name, p, err)
			}
			if d := hostpathtest.Diff(before, hostpathtest.Snapshot(t, parent)); d != "" {
				t.Fatalf("%s %q: %s", c.Name, p, d)
			}
		}
	}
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
// way the hostile cases do, with a safe path, and shows Extract accepts it:
// the refusals above are the path's.
func TestSEC16HostileEntryControlExtracts(t *testing.T) {
	f := releaseFixture(t, nil)
	parent := protectedTestParent(t)
	raw, err := json.Marshal(f.m)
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
	if _, err := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}, filepath.Join(parent, "release")); err != nil {
		t.Fatal(err)
	}
}
