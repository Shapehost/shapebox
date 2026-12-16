package release

import (
	"context"
	"crypto/ed25519"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func stagedMetadata(t *testing.T, extra map[string][]byte) (fixture, string) {
	t.Helper()
	docs := goodSBOMFiles(t)
	for k, b := range extra {
		docs[k] = b
	}
	f := sbomRelease(t, Format, docs, nil, false)
	for k, b := range licenseFixtureFiles {
		docs[k] = b
	}
	root := filepath.Join(filepath.Dir(f.mp), "metadata")
	for k, b := range docs {
		path := filepath.Join(root, k)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f, root
}

func rejectMetadata(t *testing.T, ctx context.Context, f fixture, dir string, want Expectation, kind error) {
	t.Helper()
	got, err := VerifyMetadata(ctx, f.mp, f.sp, dir, f.pub, want)
	if err == nil || kind != nil && !errors.Is(err, kind) || !reflect.DeepEqual(got, MetadataReceipt{}) {
		t.Fatalf("expected refusal without receipt, got %+v err=%v", got, err)
	}
}

func TestMetadataMatchesVerifiedArchiveWithoutPayload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record []byte
		epoch  int
	}{
		{"absent", nil, 0}, {"legacy", []byte(compatGolden), 0}, {"epoch", compatV2Bytes(t, 3), 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string][]byte{}
			if tc.record != nil {
				extra[CompatPath] = tc.record
			}
			f, dir := stagedMetadata(t, extra)
			want := faultWant
			want.MinSecurityEpoch = tc.epoch
			m, c, d, err := VerifyWithDigests(t.Context(), f.mp, f.sp, f.ap, f.pub, want)
			if err != nil || c.Epoch() != tc.epoch {
				t.Fatal("archive verification", err)
			}
			if err := os.Remove(f.ap); err != nil {
				t.Fatal(err)
			}
			got, err := VerifyMetadata(t.Context(), f.mp, f.sp, dir, f.pub, want)
			if err != nil {
				t.Fatal(err)
			}
			expected := MetadataReceipt{Operation: "verify-metadata", Format: Format, Product: Product,
				Version: m.Version, OS: m.OS, Arch: m.Arch, SourceCommit: m.SourceCommit, KeyID: m.KeyID,
				ManifestSHA256: d.ManifestSHA256, SignatureSHA256: d.SignatureSHA256, SecurityEpoch: tc.epoch}
			for _, e := range m.Files {
				if !strings.HasPrefix(e.Path, "bin/") {
					expected.Files = append(expected.Files, e)
				}
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("metadata mismatch: %+v", got)
			}
			if f.verify() == nil {
				t.Fatal("normal verification no longer requires archive")
			}
			want.MinSecurityEpoch++
			rejectMetadata(t, t.Context(), f, dir, want, ErrBelowSecurityFloor)
		})
	}
}

func TestMetadataRefusesSignedInconsistency(t *testing.T) {
	wrong := goodSBOM("node-agent")
	wrong.Packages[0].VersionInfo = "v1.2.4"
	stale := compatFixture()
	stale.SourceCommit = strings.Repeat("b", 40)
	badCompat, err := CanonicalCompat(stale)
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]map[string][]byte{
		"wrong version":     {"sbom/node-agent.spdx.json": encodeSBOM(t, wrong)},
		"wrong subject":     {"sbom/node-agent.spdx.json": encodeSBOM(t, goodSBOM("shapebox"))},
		"mismatched source": {CompatPath: badCompat},
		"invalid compat":    {CompatPath: []byte("{}")},
	} {
		t.Run(name, func(t *testing.T) {
			f, dir := stagedMetadata(t, extra)
			if !errors.Is(f.verify(), ErrInvalid) {
				t.Fatal("archive accepted incompatible documents")
			}
			rejectMetadata(t, t.Context(), f, dir, faultWant, ErrInvalid)
		})
	}
}

func TestMetadataAuthentication(t *testing.T) {
	f, dir := stagedMetadata(t, nil)
	want := faultWant
	want.Version = "v1.2.4"
	rejectMetadata(t, t.Context(), f, dir, want, ErrInvalid)
	want = faultWant
	want.Arch = "arm64"
	rejectMetadata(t, t.Context(), f, dir, want, ErrInvalid)
	wrong := f
	wrong.pub = make(ed25519.PublicKey, ed25519.PublicKeySize)
	rejectMetadata(t, t.Context(), wrong, dir, faultWant, ErrInvalid)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rejectMetadata(t, ctx, f, dir, faultWant, context.Canceled)
	if err := os.WriteFile(f.sp, make([]byte, ed25519.SignatureSize), 0600); err != nil {
		t.Fatal(err)
	}
	rejectMetadata(t, t.Context(), f, dir, faultWant, ErrInvalid)
}

func TestMetadataRequiresExactTree(t *testing.T) {
	const bill = "sbom/node-agent.spdx.json"
	for _, name := range []string{"missing LICENSE", "missing NOTICE", "missing THIRD_PARTY_NOTICES", "missing " + bill, "missing " + CompatPath,
		"change LICENSE", "change NOTICE", "change THIRD_PARTY_NOTICES", "change " + bill, "change " + CompatPath,
		"extra directory", "extra file", "extra nested", "extra compatibility", "wrong name", "directory symlink", "leaf symlink",
		"ancestor symlink", "hard link", "unsafe directory", "writable file", "executable", "fifo", "oversize", "truncated"} {
		t.Run(name, func(t *testing.T) {
			extra := map[string][]byte{}
			if name != "extra compatibility" {
				extra[CompatPath] = compatV2Bytes(t, 3)
			}
			f, dir := stagedMetadata(t, extra)
			path := func(n string) string { return filepath.Join(dir, n) }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			alt := filepath.Join(filepath.Dir(dir), "other")
			switch {
			case strings.HasPrefix(name, "missing "):
				must(os.Remove(path(strings.TrimPrefix(name, "missing "))))
			case strings.HasPrefix(name, "change "):
				p := path(strings.TrimPrefix(name, "change "))
				b, err := os.ReadFile(p)
				must(err)
				b[len(b)-1] ^= 1
				must(os.WriteFile(p, b, 0600))
			case name == "extra directory":
				must(os.Mkdir(path("empty"), 0700))
			case name == "extra file":
				must(os.WriteFile(path("unknown"), nil, 0600))
			case name == "extra nested":
				must(os.WriteFile(path("sbom/unknown"), nil, 0600))
			case name == "extra compatibility":
				must(os.MkdirAll(filepath.Dir(path(CompatPath)), 0700))
				must(os.WriteFile(path(CompatPath), compatV2Bytes(t, 3), 0600))
			case name == "wrong name":
				must(os.Rename(path(bill), path("sbom/other.spdx.json")))
			case name == "directory symlink":
				must(os.Rename(path("sbom"), alt))
				must(os.Symlink(alt, path("sbom")))
			case name == "leaf symlink":
				must(os.Rename(path(bill), alt))
				must(os.Symlink(alt, path(bill)))
			case name == "ancestor symlink":
				must(os.Symlink(filepath.Dir(dir), alt))
				dir = filepath.Join(alt, filepath.Base(dir))
			case name == "hard link":
				must(os.Link(path(bill), alt))
			case name == "unsafe directory":
				must(os.Chmod(path("sbom"), 0777))
			case name == "writable file":
				must(os.Chmod(path(bill), 0666))
			case name == "executable":
				must(os.Chmod(path(bill), 0700))
			case name == "fifo":
				must(os.Remove(path(bill)))
				must(unix.Mkfifo(path(bill), 0600))
			case name == "oversize":
				must(os.Truncate(path(bill), MaxSBOMBytes+1))
			case name == "truncated":
				must(os.Truncate(path(bill), 1))
			default:
				t.Fatal("missing mutation")
			}
			rejectMetadata(t, t.Context(), f, dir, faultWant, nil)
		})
	}
}
