package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// The fixture supplies the trusted publisher key, independently pinned
// manifest and exact executable bytes. A match checks three observations,
// without establishing that the workspace was drained or the helper ran.
func checkHelperDeclaration(ctx context.Context, archive upgradeReleaseArchive, version, manifestSHA256 string, minEpoch int, agent []byte, before, during, after [32]byte) error {
	if upgradeReviewExpired(ctx) || len(agent) == 0 || before == ([32]byte{}) || during == ([32]byte{}) || after == ([32]byte{}) {
		return ErrRecoveryRequired
	}
	want := release.Expectation{Version: version, OS: "linux", Arch: "amd64", MinSecurityEpoch: minEpoch}
	m, compat, pins, err := release.VerifyWithDigests(ctx, archive.Manifest, archive.Signature, archive.Archive, archive.Key, want)
	if err != nil || compat == nil || pins.ManifestSHA256 != manifestSHA256 {
		return ErrRecoveryRequired
	}
	if !compat.Record.HelperStartWritesState && (before != during || before != after) {
		return ErrRecoveryRequired
	}
	for _, entry := range m.Files {
		if entry.Path == "bin/node-agent" && entry.Mode == 0755 && entry.Size == int64(len(agent)) && entry.SHA256 == hash(agent) && !upgradeReviewExpired(ctx) {
			return nil
		}
	}
	return ErrRecoveryRequired
}

func TestHelperStartupSignedDeclaration(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The publisher, release version and executable stay the same. Only
	// the exact manifest pin distinguishes the two signed declarations.
	build := func(writes bool) (upgradeReleaseArchive, string) {
		t.Helper()
		f := newUpgradeFixture(t)
		f.e.Compat.Record.HelperStartWritesState = writes
		_, catalog := archiveUpgradeWithKey(t, f, "new", key)
		return catalog[f.b.ManifestSHA256], f.b.ManifestSHA256
	}
	readOnly, pin := build(false)
	writing, writingPin := build(true)
	a, b := sha256.Sum256([]byte("drained")), sha256.Sum256([]byte("changed"))
	var missing [32]byte
	for _, tc := range []struct {
		name                  string
		archive               upgradeReleaseArchive
		manifest, agent       string
		before, during, after [32]byte
		want                  error
	}{
		{"unchanged", readOnly, pin, "new", a, a, a, nil},
		{"transient change", readOnly, pin, "new", a, b, a, ErrRecoveryRequired},
		{"persistent change", readOnly, pin, "new", a, b, b, ErrRecoveryRequired},
		{"shutdown change", readOnly, pin, "new", a, a, b, ErrRecoveryRequired},
		{"declared change", writing, writingPin, "new", a, b, b, nil},
		{"conservative declaration", writing, writingPin, "new", a, a, a, nil},
		{"other signed manifest", writing, pin, "new", a, b, b, ErrRecoveryRequired},
		{"other agent", writing, writingPin, "old", a, a, a, ErrRecoveryRequired},
		{"missing before", writing, writingPin, "new", missing, a, a, ErrRecoveryRequired},
		{"missing during", writing, writingPin, "new", a, missing, a, ErrRecoveryRequired},
		{"missing after", writing, writingPin, "new", a, a, missing, ErrRecoveryRequired},
		{"empty observations", readOnly, pin, "new", missing, missing, missing, ErrRecoveryRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHelperDeclaration(t.Context(), tc.archive, "v1.4.0", tc.manifest, 2, []byte(tc.agent), tc.before, tc.during, tc.after)
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	refuse := func(archive upgradeReleaseArchive, manifest, version string, floor int) {
		t.Helper()
		if err := checkHelperDeclaration(t.Context(), archive, version, manifest, floor, []byte("new"), a, a, a); err != ErrRecoveryRequired {
			t.Fatal("accepted mismatched or missing release evidence", err)
		}
	}
	refuse(readOnly, pin, "v1.4.1", 2)
	refuse(readOnly, pin, "v1.4.0", 3)
	wrongSignature := readOnly
	wrongSignature.Signature = writing.Signature
	refuse(wrongSignature, pin, "v1.4.0", 2)
	wrongArchive := readOnly
	wrongArchive.Archive = writing.Archive
	refuse(wrongArchive, pin, "v1.4.0", 2)

	// A signed release can verify without compat at epoch zero. It still
	// cannot substantiate a declaration about helper startup.
	f := newUpgradeFixture(t)
	f.e.Manifest.Files = slices.DeleteFunc(f.e.Manifest.Files, func(e release.Entry) bool { return e.Path == release.CompatPath })
	_, catalog := archiveUpgradeWithKey(t, f, "new", key)
	plain := catalog[f.b.ManifestSHA256]
	want := release.Expectation{Version: f.e.Manifest.Version, OS: "linux", Arch: "amd64"}
	if _, compat, err := release.VerifyWithCompat(t.Context(), plain.Manifest, plain.Signature, plain.Archive, plain.Key, want); err != nil || compat != nil {
		t.Fatal("expected a valid release without compatibility metadata", err)
	}
	refuse(plain, f.b.ManifestSHA256, want.Version, 0)
}
