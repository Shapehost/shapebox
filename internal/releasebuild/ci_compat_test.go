package releasebuild

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/securityepoch"
)

func TestBuildCICompatibilityDeclaration(t *testing.T) {
	for _, tc := range []struct {
		path, version, floor string
	}{
		{"compat.json", "v0.0.0-ci", "v0.0.0-ci"},
		{"compat-r2.json", "v0.0.0-ci.2", "v0.0.0-ci"},
		{"compat-r3.json", "v0.0.0-ci.3", "v0.0.0-ci.3"},
		{"compat-r4.json", "v0.0.0-ci.4", "v0.0.0-ci.3"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			checkCICompatibilityDeclaration(t, tc.path, tc.version, tc.floor)
		})
	}
}

func checkCICompatibilityDeclaration(t *testing.T, name, version, floor string) {
	t.Helper()
	o, run := fixture(t)
	o.Version = version
	o.Compat = "scripts/ci/testdata/" + name
	for _, path := range []string{o.Compat, securityepoch.SourcePath} {
		raw, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		writeTree(t, o.Repository, map[string]string{path: string(raw)})
	}

	result, err := build(t.Context(), o, run)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := loadKey(o.SigningKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: securityepoch.Current}
	m, receipt, err := release.VerifyWithCompat(t.Context(), result.Manifest, result.Signature, result.Archive, pub, want)
	if err != nil {
		t.Fatal(err)
	}

	epoch := securityepoch.Current
	expected := release.Compat{
		Version:                2,
		Release:                o.Version,
		SourceCommit:           strings.Repeat("a", 40),
		CPMinSchemaVersion:     118,
		NodeRollbackFloor:      floor,
		SecurityEpoch:          &epoch,
		HelperStartWritesState: true,
		PreflightDigestVersion: 2,
		SnapshotFormat:         "ci-fixture",
		TransitionFrom:         []string{},
	}
	if m.SourceCommit != expected.SourceCommit {
		t.Fatalf("manifest source commit = %q, want %q", m.SourceCommit, expected.SourceCommit)
	}
	raw, err := release.CanonicalCompat(expected)
	if err != nil {
		t.Fatal(err)
	}
	if got := extractVerified(t, o, result)[release.CompatPath]; !bytes.Equal(got, raw) {
		t.Fatalf("staged CI record = %q, want %q", got, raw)
	}
	wantReceipt := &release.CompatRecord{SHA256: sha(raw), Record: expected}
	if !reflect.DeepEqual(receipt, wantReceipt) {
		t.Fatalf("CI receipt = %+v, want %+v", receipt, wantReceipt)
	}
}
