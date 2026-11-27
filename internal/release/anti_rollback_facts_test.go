package release

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Slice A0 of docs/design/release-anti-rollback.md pins facts F2 and F3 before any
// anti-rollback code exists.
//
// F2: the verifier refuses a manifest that names another version than the operator
// expects. The only guard for the version is the exact string comparison at
// verifiedArchive's `m.Version != want.Version`, so each case below fails on a
// mutation of that comparison (dropping it, or replacing it with SemVer precedence,
// which ignores build metadata). The OS and arch have two guards, the expectation
// check `want.OS != "linux" || want.Arch != "amd64"` and the comparison with the
// manifest. The manifest decoder admits only linux/amd64 as well, so the second guard
// is reachable only if the first is removed; the OS and arch cases fail only when both
// are mutated.
//
// F3: an older release that the operator names explicitly verifies and extracts. There
// is no freshness or anti-rollback check in the verifier.

func TestVerifyRefusesAnotherExpectedVersionOSOrArch(t *testing.T) {
	f := releaseFixture(t, nil)
	for name, want := range map[string]Expectation{
		"newer version":         {Version: "v1.2.4", OS: "linux", Arch: "amd64"},
		"older version":         {Version: "v1.2.2", OS: "linux", Arch: "amd64"},
		"prerelease":            {Version: "v1.2.3-rc.1", OS: "linux", Arch: "amd64"},
		"build metadata":        {Version: "v1.2.3+other", OS: "linux", Arch: "amd64"},
		"other os":              {Version: "v1.2.3", OS: "darwin", Arch: "amd64"},
		"other arch":            {Version: "v1.2.3", OS: "linux", Arch: "arm64"},
		"empty version":         {OS: "linux", Arch: "amd64"},
		"version without v":     {Version: "1.2.3", OS: "linux", Arch: "amd64"},
		"case-variant os":       {Version: "v1.2.3", OS: "Linux", Arch: "amd64"},
		"case-variant arch":     {Version: "v1.2.3", OS: "linux", Arch: "AMD64"},
		"version with trailing": {Version: "v1.2.3 ", OS: "linux", Arch: "amd64"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want); !errors.Is(e, ErrInvalid) {
				t.Fatalf("verify with %+v: %v", want, e)
			}
			dest := filepath.Join(protectedTestParent(t), "out")
			if _, _, e := ExtractWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want, dest); !errors.Is(e, ErrInvalid) {
				t.Fatalf("extract with %+v: %v", want, e)
			}
			if _, e := os.Lstat(dest); !os.IsNotExist(e) {
				t.Fatal("refused extract published", e)
			}
		})
	}
	if e := f.verify(); e != nil {
		t.Fatal("the expected version no longer verifies", e)
	}
}

// TestBuildMetadataVariantIsAnotherRelease pins that the version comparison is exact:
// two versions that SemVer orders as equal are still different releases, so a
// manifest for v1.2.3+a does not verify as v1.2.3+b.
func TestBuildMetadataVariantIsAnotherRelease(t *testing.T) {
	f := releaseFixture(t, nil)
	f.m.Version = "v1.2.3+a"
	f.sign(t)
	if order, e := CompareVersions("v1.2.3+a", "v1.2.3+b"); e != nil || order != 0 {
		t.Fatal("fixture assumption", order, e)
	}
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3+b", OS: "linux", Arch: "amd64"}); !errors.Is(e, ErrInvalid) {
		t.Fatal("build-metadata variant accepted", e)
	}
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: "v1.2.3+a", OS: "linux", Arch: "amd64"}); e != nil {
		t.Fatal(e)
	}
}

// TestOlderReleaseNamedExplicitlyVerifies pins F3: nothing in the verifier knows that
// a newer release exists or has run, so an older signed release verifies and extracts
// when the operator names it.
func TestOlderReleaseNamedExplicitlyVerifies(t *testing.T) {
	newer := releaseFixture(t, nil)
	older := releaseFixture(t, nil)
	older.pub, older.key = newer.pub, newer.key
	older.m.KeyID = newer.m.KeyID
	older.m.Version = "v0.9.0"
	older.sign(t)
	if e := newer.verify(); e != nil {
		t.Fatal(e)
	}
	want := Expectation{Version: "v0.9.0", OS: "linux", Arch: "amd64"}
	m, record, e := VerifyWithCompat(context.Background(), older.mp, older.sp, older.ap, older.pub, want)
	if e != nil || m.Version != "v0.9.0" || record != nil {
		t.Fatal("older release named explicitly", m.Version, record, e)
	}
	dest := filepath.Join(protectedTestParent(t), "older")
	if _, _, e = ExtractWithCompat(context.Background(), older.mp, older.sp, older.ap, older.pub, want, dest); e != nil {
		t.Fatal("older release extract", e)
	}
	if b, e := os.ReadFile(filepath.Join(dest, "bin/vmctl")); e != nil || string(b) != string(older.payload) {
		t.Fatal("older release not extracted", e)
	}
}
