package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func compatFixture() Compat {
	return Compat{Version: 1, Release: "v1.2.3", SourceCommit: strings.Repeat("a", 40), CPMinSchemaVersion: 75, NodeRollbackFloor: "v1.2.0", HelperStartWritesState: false, PreflightDigestVersion: 2, SnapshotFormat: "fc-1.16", TransitionFrom: []string{strings.Repeat("1", 64), strings.Repeat("2", 64)}}
}

const compatGolden = `{"version":1,"release":"v1.2.3","source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":["1111111111111111111111111111111111111111111111111111111111111111","2222222222222222222222222222222222222222222222222222222222222222"]}` + "\n"

func TestCompatCanonicalGoldenBytes(t *testing.T) {
	b, e := CanonicalCompat(compatFixture())
	if e != nil || string(b) != compatGolden {
		t.Fatalf("canonical bytes drifted: %v\n%s", e, b)
	}
	m := Manifest{Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40)}
	c, e := DecodeCompat(b, m)
	if e != nil {
		t.Fatal(e)
	}
	again, _ := CanonicalCompat(c)
	if !bytes.Equal(again, b) {
		t.Fatal("round trip changed bytes")
	}
	empty := compatFixture()
	empty.TransitionFrom = []string{}
	if b, e = CanonicalCompat(empty); e != nil || !strings.HasSuffix(string(b), `"transition_from":[]}`+"\n") {
		t.Fatal("empty transition_from", string(b), e)
	}
}

func TestCompatStrictReaderRefuses(t *testing.T) {
	m := Manifest{Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40)}
	byteCases := map[string]string{
		"missing_helper_start": strings.Replace(compatGolden, `"helper_start_writes_state":false,`, ``, 1),
		"null_helper_start":    strings.Replace(compatGolden, `"helper_start_writes_state":false`, `"helper_start_writes_state":null`, 1),
		"null_transition_from": strings.Replace(compatGolden, `"transition_from":["1111111111111111111111111111111111111111111111111111111111111111","2222222222222222222222222222222222222222222222222222222222222222"]`, `"transition_from":null`, 1),
		"missing_floor":        strings.Replace(compatGolden, `"node_rollback_floor":"v1.2.0",`, ``, 1),
		"unknown_field":        strings.Replace(compatGolden, `{"version":1,`, `{"version":1,"extra":1,`, 1),
		"duplicate_field":      strings.Replace(compatGolden, `{"version":1,`, `{"version":1,"version":1,`, 1),
		"reordered":            strings.Replace(compatGolden, `{"version":1,"release":"v1.2.3",`, `{"release":"v1.2.3","version":1,`, 1),
		"whitespace":           strings.Replace(compatGolden, `"version":1`, `"version": 1`, 1),
		"no_newline":           strings.TrimSuffix(compatGolden, "\n"),
		"trailing":             compatGolden + "{}",
		"string_bool":          strings.Replace(compatGolden, `"helper_start_writes_state":false`, `"helper_start_writes_state":"false"`, 1),
		"empty":                "",
		"oversize":             compatGolden + strings.Repeat(" ", MaxCompatBytes),
		"release_mismatch":     strings.Replace(compatGolden, `"release":"v1.2.3"`, `"release":"v1.2.4"`, 1),
		"commit_mismatch":      strings.Replace(compatGolden, `"source_commit":"aaaa`, `"source_commit":"bbbb`, 1),
		"escaped_snapshot":     strings.Replace(compatGolden, `"snapshot_format":"fc-1.16"`, `"snapshot_format":"fc\u002d1.16"`, 1),
		"upper_key":            strings.Replace(compatGolden, `{"version":1,`, `{"VERSION":1,`, 1),
		"float_schema":         strings.Replace(compatGolden, `"cp_min_schema_version":75`, `"cp_min_schema_version":75.0`, 1),
	}
	for name, raw := range byteCases {
		t.Run(name, func(t *testing.T) {
			if _, e := DecodeCompat([]byte(raw), m); !errors.Is(e, ErrInvalid) {
				t.Fatal("accepted", e)
			}
		})
	}
	other := strings.Repeat("3", 64)
	recordCases := map[string]func(*Compat){
		"version_0":             func(c *Compat) { c.Version = 0 },
		"version_2":             func(c *Compat) { c.Version = 2 },
		"bad_release":           func(c *Compat) { c.Release = "1.2.3" },
		"bad_commit":            func(c *Compat) { c.SourceCommit = strings.Repeat("A", 40) },
		"schema_0":              func(c *Compat) { c.CPMinSchemaVersion = 0 },
		"schema_huge":           func(c *Compat) { c.CPMinSchemaVersion = 10000 },
		"bad_floor":             func(c *Compat) { c.NodeRollbackFloor = "latest" },
		"floor_above_release":   func(c *Compat) { c.NodeRollbackFloor = "v1.2.4" },
		"floor_prerelease_over": func(c *Compat) { c.Release = "v1.2.3-rc.1"; c.NodeRollbackFloor = "v1.2.3" },
		"preflight_0":           func(c *Compat) { c.PreflightDigestVersion = 0 },
		"preflight_3":           func(c *Compat) { c.PreflightDigestVersion = 3 },
		"snapshot_empty":        func(c *Compat) { c.SnapshotFormat = "" },
		"snapshot_upper":        func(c *Compat) { c.SnapshotFormat = "FC" },
		"snapshot_slash":        func(c *Compat) { c.SnapshotFormat = "fc/1" },
		"transition_nil":        func(c *Compat) { c.TransitionFrom = nil },
		"transition_unsorted":   func(c *Compat) { c.TransitionFrom = []string{strings.Repeat("2", 64), strings.Repeat("1", 64)} },
		"transition_duplicate":  func(c *Compat) { c.TransitionFrom = []string{other, other} },
		"transition_bad_hex":    func(c *Compat) { c.TransitionFrom = []string{strings.Repeat("g", 64)} },
		"transition_too_many": func(c *Compat) {
			c.TransitionFrom = nil
			for i := 0; i <= MaxTransitionFrom; i++ {
				c.TransitionFrom = append(c.TransitionFrom, digest([]byte{byte(i)}))
			}
			sort.Strings(c.TransitionFrom)
		},
	}
	for name, change := range recordCases {
		t.Run(name, func(t *testing.T) {
			c := compatFixture()
			change(&c)
			if _, e := CanonicalCompat(c); !errors.Is(e, ErrInvalid) {
				t.Fatal("invalid record encoded", e)
			}
		})
	}
	// Edge values that are valid.
	for name, change := range map[string]func(*Compat){
		"floor_equals_release": func(c *Compat) { c.NodeRollbackFloor = c.Release },
		"floor_prerelease":     func(c *Compat) { c.NodeRollbackFloor = "v1.2.3-rc.1" },
		"preflight_1":          func(c *Compat) { c.PreflightDigestVersion = 1 },
		"schema_1":             func(c *Compat) { c.CPMinSchemaVersion = 1 },
		"schema_9999":          func(c *Compat) { c.CPMinSchemaVersion = 9999 },
		"writes_state":         func(c *Compat) { c.HelperStartWritesState = true },
		"transition_max": func(c *Compat) {
			c.TransitionFrom = nil
			for i := 0; i < MaxTransitionFrom; i++ {
				c.TransitionFrom = append(c.TransitionFrom, digest([]byte{byte(i)}))
			}
			sort.Strings(c.TransitionFrom)
		},
		"snapshot_single_digit": func(c *Compat) { c.SnapshotFormat = "1" },
	} {
		t.Run("valid_"+name, func(t *testing.T) {
			c := compatFixture()
			change(&c)
			b, e := CanonicalCompat(c)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = DecodeCompat(b, m); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestCompareVersionsPrecedence(t *testing.T) {
	ordered := []string{"v0.9.9", "v1.0.0-1", "v1.0.0-2", "v1.0.0-10", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-alpha.beta", "v1.0.0-beta", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0", "v1.0.1", "v1.1.0", "v1.10.0", "v2.0.0"}
	for i := range ordered {
		for j := range ordered {
			got, e := CompareVersions(ordered[i], ordered[j])
			want := cmpUint(uint64(i), uint64(j))
			if e != nil || got != want {
				t.Fatalf("%s vs %s: %d want %d (%v)", ordered[i], ordered[j], got, want, e)
			}
		}
	}
	if c, e := CompareVersions("v1.0.0+build.1", "v1.0.0+build.2"); e != nil || c != 0 {
		t.Fatal("build metadata takes part in precedence", c, e)
	}
	for _, bad := range [][2]string{{"1.0.0", "v1.0.0"}, {"v1.0.0", "v01.0.0"}, {"v18446744073709551616.0.0", "v1.0.0"}, {"v1.0.0-18446744073709551616", "v1.0.0"}} {
		if _, e := CompareVersions(bad[0], bad[1]); !errors.Is(e, ErrInvalid) {
			t.Fatal("invalid version ordered", bad)
		}
	}
}

type releaseFile struct {
	path string
	mode int64
	data []byte
}

// multiFileFixture builds a signed release over the given files, in manifest order.
func multiFileFixture(t *testing.T, files []releaseFile) fixture {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	var entries []Entry
	for _, f := range files {
		if e = tw.WriteHeader(&tar.Header{Name: f.path, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}); e != nil {
			t.Fatal(e)
		}
		if _, e = tw.Write(f.data); e != nil {
			t.Fatal(e)
		}
		entries = append(entries, Entry{Path: f.path, Size: int64(len(f.data)), SHA256: digest(f.data), Mode: uint32(f.mode)})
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
	f := fixture{pub: pub, key: key, mp: filepath.Join(dir, "manifest.json"), sp: filepath.Join(dir, "manifest.sig"), ap: filepath.Join(dir, "release.tar.gz")}
	f.m = Manifest{Format: 1, Product: "agents-cloud", Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40), GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: KeyID(pub), Archive: Archive{Name: "release.tar.gz", Size: int64(b.Len()), SHA256: digest(b.Bytes())}, Files: entries}
	if e = os.WriteFile(f.ap, b.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	f.sign(t)
	return f
}

func compatRelease(t *testing.T, compat []byte, mode int64) fixture {
	return multiFileFixture(t, []releaseFile{{"bin/node-agent", 0755, []byte("node agent\n")}, {CompatPath, mode, compat}})
}

func TestVerifyReportsCompatRecord(t *testing.T) {
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	f := compatRelease(t, []byte(compatGolden), 0644)
	m, record, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want)
	if e != nil || record == nil || record.SHA256 != digest([]byte(compatGolden)) || record.Record.Release != m.Version || record.Record.TransitionFrom[1] != strings.Repeat("2", 64) {
		t.Fatal("compat record", record, e)
	}
	if _, e = Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, want); e != nil {
		t.Fatal("plain verify of a release with a record", e)
	}
	// A release without the record (every release before slice U1) still verifies.
	old := releaseFixture(t, nil)
	if _, record, e = VerifyWithCompat(context.Background(), old.mp, old.sp, old.ap, old.pub, want); e != nil || record != nil {
		t.Fatal("release without a record", record, e)
	}
}

func TestVerifyRefusesInvalidSignedCompat(t *testing.T) {
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	for name, f := range map[string]fixture{
		// Signed and hash-consistent, but refused by the strict reader.
		"noncanonical":     compatRelease(t, []byte(strings.Replace(compatGolden, `"version":1`, `"version": 1`, 1)), 0644),
		"release_mismatch": compatRelease(t, []byte(strings.Replace(compatGolden, `"release":"v1.2.3"`, `"release":"v1.2.2"`, 1)), 0644),
		"null":             compatRelease(t, []byte(strings.Replace(compatGolden, `"helper_start_writes_state":false`, `"helper_start_writes_state":null`, 1)), 0644),
		"executable":       compatRelease(t, []byte(compatGolden), 0755),
		"oversize":         compatRelease(t, bytes.Repeat([]byte{' '}, MaxCompatBytes+1), 0644),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want); !errors.Is(e, ErrInvalid) {
				t.Fatal("invalid record verified", e)
			}
			if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, want); !errors.Is(e, ErrInvalid) {
				t.Fatal("plain verify accepted an invalid record", e)
			}
		})
	}
	// Tampered record bytes in the archive fail the signed hash.
	f := compatRelease(t, []byte(compatGolden), 0644)
	tampered := compatRelease(t, []byte(strings.Replace(compatGolden, `"helper_start_writes_state":false`, `"helper_start_writes_state":true `, 1)), 0644)
	tb, e := os.ReadFile(tampered.ap)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(f.ap, tb, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want); !errors.Is(e, ErrInvalid) {
		t.Fatal("tampered record verified", e)
	}
}

func TestExtractPublishesNothingOnInvalidCompat(t *testing.T) {
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	bad := compatRelease(t, []byte(strings.Replace(compatGolden, `"release":"v1.2.3"`, `"release":"v1.2.2"`, 1)), 0644)
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	if _, _, e := ExtractWithCompat(context.Background(), bad.mp, bad.sp, bad.ap, bad.pub, want, dest); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid record extracted", e)
	}
	if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
		t.Fatal("refused extract left files", entries, e)
	}
	good := compatRelease(t, []byte(compatGolden), 0644)
	_, record, e := ExtractWithCompat(context.Background(), good.mp, good.sp, good.ap, good.pub, want, dest)
	if e != nil || record == nil || record.SHA256 != digest([]byte(compatGolden)) {
		t.Fatal("extract record", record, e)
	}
	if b, e := os.ReadFile(filepath.Join(dest, CompatPath)); e != nil || string(b) != compatGolden {
		t.Fatal("extracted record bytes", e)
	}
}
