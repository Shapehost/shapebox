package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

const fixtureDeclaration = `{"version":1,"release":"v1.2.3","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":[]}`

// fixtureCompat is the canonical record the build derives from fixtureDeclaration at
// the fixture's source revision.
const fixtureCompat = `{"version":1,"release":"v1.2.3","source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":[]}` + "\n"

func compatOptions(t *testing.T, declaration string) (Options, runner) {
	t.Helper()
	o, run := fixture(t)
	o.Compat = "release/compat.json"
	writeTree(t, o.Repository, map[string]string{o.Compat: declaration})
	return o, run
}

// TestBuildEmitsSignedCompatRecord pins slice U1's build half: the declaration becomes
// a canonical, signed ordinary manifest entry that release verify reports, the build
// fills source_commit from the clean revision, and two builds are byte-identical.
func TestBuildEmitsSignedCompatRecord(t *testing.T) {
	o, run := compatOptions(t, fixtureDeclaration+"\n")
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	got := extractVerified(t, o, a)
	if string(got[release.CompatPath]) != fixtureCompat {
		t.Fatalf("compat record bytes: %q", got[release.CompatPath])
	}
	var entry *release.Entry
	for _, f := range readManifest(t, a.Manifest).Files {
		if f.Path == release.CompatPath {
			f := f
			entry = &f
		}
	}
	if entry == nil || entry.Mode != 0644 || entry.SHA256 != sha([]byte(fixtureCompat)) {
		t.Fatal("compat manifest entry", entry)
	}
	key, _, e := loadKey(o.SigningKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	_, record, e := release.VerifyWithCompat(context.Background(), a.Manifest, a.Signature, a.Archive, key.Public().(ed25519.PublicKey), release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"})
	if e != nil || record == nil || record.SHA256 != entry.SHA256 || record.Record.SourceCommit != strings.Repeat("a", 40) || record.Record.CPMinSchemaVersion != 75 || record.Record.NodeRollbackFloor != "v1.2.0" {
		t.Fatal("verified compat record", record, e)
	}
	o.OutputDir += "2"
	b, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{a.Archive, b.Archive}, {a.Manifest, b.Manifest}, {a.Signature, b.Signature}} {
		x, _ := os.ReadFile(pair[0])
		y, _ := os.ReadFile(pair[1])
		if !bytes.Equal(x, y) {
			t.Fatal("compat build is not reproducible", pair)
		}
	}
}

// TestBuildWithoutCompatShipsNoRecord pins the optional default: without -compat the
// manifest has no compatibility entry and verifies with a nil record.
func TestBuildWithoutCompatShipsNoRecord(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range readManifest(t, a.Manifest).Files {
		if strings.HasPrefix(f.Path, "share/agents-cloud/") {
			t.Fatal("record shipped without a declaration", f.Path)
		}
	}
	key, _, _ := loadKey(o.SigningKeyFile)
	if _, record, e := release.VerifyWithCompat(context.Background(), a.Manifest, a.Signature, a.Archive, key.Public().(ed25519.PublicKey), release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}); e != nil || record != nil {
		t.Fatal(record, e)
	}
}

func TestBuildRefusesInvalidCompatDeclaration(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(fixtureDeclaration, old) {
			t.Fatal("fixture lacks", old)
		}
		return strings.Replace(fixtureDeclaration, old, new, 1)
	}
	cases := map[string]string{
		"missing_helper_start": replace(`"helper_start_writes_state":false,`, ``),
		"missing_floor":        replace(`"node_rollback_floor":"v1.2.0",`, ``),
		"null_helper_start":    replace(`"helper_start_writes_state":false`, `"helper_start_writes_state":null`),
		"null_transition_from": replace(`"transition_from":[]`, `"transition_from":null`),
		"unknown_field":        replace(`{"version":1,`, `{"version":1,"extra":1,`),
		"source_commit_given":  replace(`{"version":1,`, `{"version":1,"source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",`),
		"case_variant_key":     replace(`{"version":1,`, `{"VERSION":1,`),
		"duplicate_key":        replace(`{"version":1,`, `{"version":1,"version":1,`),
		"trailing":             fixtureDeclaration + "{}",
		"not_object":           "[]",
		"release_mismatch":     replace(`"release":"v1.2.3"`, `"release":"v1.2.4"`),
		"floor_above_release":  replace(`"node_rollback_floor":"v1.2.0"`, `"node_rollback_floor":"v1.3.0"`),
		"schema_zero":          replace(`"cp_min_schema_version":75`, `"cp_min_schema_version":0`),
		"schema_negative":      replace(`"cp_min_schema_version":75`, `"cp_min_schema_version":-1`),
		"schema_float":         replace(`"cp_min_schema_version":75`, `"cp_min_schema_version":75.5`),
		"schema_overflow":      replace(`"cp_min_schema_version":75`, `"cp_min_schema_version":99999999999999999999`),
		"preflight_three":      replace(`"preflight_digest_version":2`, `"preflight_digest_version":3`),
		"version_two":          replace(`{"version":1,`, `{"version":2,`),
		"bad_transition":       replace(`"transition_from":[]`, `"transition_from":["x"]`),
		"string_bool":          replace(`"helper_start_writes_state":false`, `"helper_start_writes_state":"false"`),
	}
	for name, declaration := range cases {
		t.Run(name, func(t *testing.T) {
			o, run := compatOptions(t, declaration)
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("invalid declaration built")
			}
			if _, e := os.Lstat(o.OutputDir); e == nil {
				t.Fatal("failed build left output directory")
			}
		})
	}
	for name, path := range map[string]string{"absolute": "/etc/compat.json", "parent": "../compat.json", "unclean": "release//compat.json", "missing": "release/absent.json"} {
		t.Run("path_"+name, func(t *testing.T) {
			o, run := compatOptions(t, fixtureDeclaration)
			// Each refused path names a readable, valid declaration, so the refusal
			// is the path rule and not a missing file.
			switch name {
			case "parent":
				writeTree(t, filepath.Dir(o.Repository), map[string]string{"compat.json": fixtureDeclaration})
			case "absolute":
				writeTree(t, o.Repository, map[string]string{"etc/compat.json": fixtureDeclaration})
			}
			o.Compat = path
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("unsafe declaration path built")
			}
		})
	}
	t.Run("path_symlink", func(t *testing.T) {
		o, run := compatOptions(t, fixtureDeclaration)
		outside := filepath.Join(filepath.Dir(o.Repository), "outside.json")
		if e := os.WriteFile(outside, []byte(fixtureDeclaration), 0600); e != nil {
			t.Fatal(e)
		}
		source := filepath.Join(o.Repository, o.Compat)
		os.Remove(source)
		if e := os.Symlink(outside, source); e != nil {
			t.Fatal(e)
		}
		if _, e := build(context.Background(), o, run); e == nil {
			t.Fatal("linked declaration built")
		}
	})
}
