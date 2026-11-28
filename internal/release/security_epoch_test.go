package release

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Slice A1 of docs/design/release-anti-rollback.md: compat.json version 2 carries
// security_epoch, and Expectation.MinSecurityEpoch refuses a release below it.

const compatV2Golden = `{"version":2,"release":"v1.2.3","source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","security_epoch":3,"helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":["1111111111111111111111111111111111111111111111111111111111111111","2222222222222222222222222222222222222222222222222222222222222222"]}` + "\n"

func epochPtr(n int) *int { return &n }

func compatV2Fixture(epoch int) Compat {
	c := compatFixture()
	c.Version = 2
	c.SecurityEpoch = epochPtr(epoch)
	return c
}

func compatV2Bytes(t *testing.T, epoch int) []byte {
	t.Helper()
	b, e := CanonicalCompat(compatV2Fixture(epoch))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestCompatV2CanonicalGoldenBytes(t *testing.T) {
	b, e := CanonicalCompat(compatV2Fixture(3))
	if e != nil || string(b) != compatV2Golden {
		t.Fatalf("version 2 canonical bytes: %v\n%s", e, b)
	}
	m := Manifest{Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40)}
	c, e := DecodeCompat(b, m)
	if e != nil || c.Version != 2 || c.Epoch() != 3 {
		t.Fatal("decode version 2", c, e)
	}
	// Epoch 0 is still written in a version 2 record.
	zero, e := CanonicalCompat(compatV2Fixture(0))
	if e != nil || !strings.Contains(string(zero), `"node_rollback_floor":"v1.2.0","security_epoch":0,"helper_start_writes_state"`) {
		t.Fatal("version 2 at epoch 0", string(zero), e)
	}
	max, e := CanonicalCompat(compatV2Fixture(MaxSecurityEpoch))
	if e != nil || !strings.Contains(string(max), `"security_epoch":65535,`) {
		t.Fatal("version 2 at the largest epoch", string(max), e)
	}
	// The version 1 encoding is unchanged by the new field.
	if b, e = CanonicalCompat(compatFixture()); e != nil || string(b) != compatGolden || strings.Contains(string(b), "security_epoch") {
		t.Fatal("version 1 bytes changed", string(b), e)
	}
	if c, e = DecodeCompat([]byte(compatGolden), m); e != nil || c.SecurityEpoch != nil || c.Epoch() != 0 {
		t.Fatal("version 1 epoch", c, e)
	}
	var none *CompatRecord
	if none.Epoch() != 0 {
		t.Fatal("a release without a record must have epoch 0")
	}
}

func TestCompatV2StrictReaderRefuses(t *testing.T) {
	m := Manifest{Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40)}
	v1WithEpoch := strings.Replace(compatGolden, `"node_rollback_floor":"v1.2.0",`, `"node_rollback_floor":"v1.2.0","security_epoch":0,`, 1)
	for name, b := range map[string]string{
		"v1 with epoch":       v1WithEpoch,
		"v2 without epoch":    strings.Replace(compatV2Golden, `"security_epoch":3,`, ``, 1),
		"v2 null epoch":       strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":null`, 1),
		"negative":            strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":-1`, 1),
		"negative zero":       strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":-0`, 1),
		"over max":            strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":65536`, 1),
		"leading zero":        strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":03`, 1),
		"float":               strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":3.0`, 1),
		"exponent":            strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":3e0`, 1),
		"string":              strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":"3"`, 1),
		"bool":                strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":true`, 1),
		"upper key":           strings.Replace(compatV2Golden, `"security_epoch"`, `"SECURITY_EPOCH"`, 1),
		"duplicate":           strings.Replace(compatV2Golden, `"security_epoch":3,`, `"security_epoch":3,"security_epoch":3,`, 1),
		"moved first":         `{"security_epoch":3,` + strings.Replace(strings.TrimPrefix(compatV2Golden, "{"), `"security_epoch":3,`, ``, 1),
		"moved last":          strings.Replace(strings.Replace(compatV2Golden, `"security_epoch":3,`, ``, 1), `]}`, `],"security_epoch":3}`, 1),
		"version 3":           strings.Replace(compatV2Golden, `"version":2`, `"version":3`, 1),
		"version 0":           strings.Replace(compatGolden, `"version":1`, `"version":0`, 1),
		"whitespace":          strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch": 3`, 1),
		"v2 release mismatch": strings.Replace(compatV2Golden, `"release":"v1.2.3"`, `"release":"v1.2.4"`, 1),
	} {
		if c, e := DecodeCompat([]byte(b), m); e == nil {
			t.Errorf("%s accepted as %+v", name, c)
		}
	}
	for name, c := range map[string]Compat{
		"v1 with epoch":    func() Compat { c := compatFixture(); c.SecurityEpoch = epochPtr(0); return c }(),
		"v2 without epoch": func() Compat { c := compatV2Fixture(0); c.SecurityEpoch = nil; return c }(),
		"v2 negative":      compatV2Fixture(-1),
		"v2 over max":      compatV2Fixture(MaxSecurityEpoch + 1),
	} {
		if b, e := CanonicalCompat(c); e == nil {
			t.Errorf("%s encoded as %s", name, b)
		}
	}
}

// TestMinSecurityEpochRefusesDowngrade is the verifier half of design §3.6: a release
// whose epoch is below the asserted floor is refused, extraction publishes nothing, and
// a release without an epoch (no record, or a version 1 record) counts as 0.
func TestMinSecurityEpochRefusesDowngrade(t *testing.T) {
	want := func(floor int) Expectation {
		return Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64", MinSecurityEpoch: floor}
	}
	releases := map[string]fixture{
		"no record":  releaseFixture(t, nil),
		"v1":         compatRelease(t, []byte(compatGolden), 0644),
		"v2 epoch 0": compatRelease(t, compatV2Bytes(t, 0), 0644),
		"v2 epoch 3": compatRelease(t, compatV2Bytes(t, 3), 0644),
		"v2 max":     compatRelease(t, compatV2Bytes(t, MaxSecurityEpoch), 0644),
	}
	epochs := map[string]int{"no record": 0, "v1": 0, "v2 epoch 0": 0, "v2 epoch 3": 3, "v2 max": MaxSecurityEpoch}
	for name, f := range releases {
		for _, floor := range []int{0, 1, 2, 3, 4, MaxSecurityEpoch} {
			epoch := epochs[name]
			_, record, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want(floor))
			parent := protectedTestParent(t)
			dest := filepath.Join(parent, "release")
			_, xrecord, xe := ExtractWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want(floor), dest)
			if epoch >= floor {
				if e != nil || xe != nil || record.Epoch() != epoch || xrecord.Epoch() != epoch {
					t.Fatalf("%s at floor %d: %v %v", name, floor, e, xe)
				}
				continue
			}
			for _, err := range []error{e, xe} {
				var floorErr *SecurityFloorError
				if !errors.As(err, &floorErr) || floorErr.Epoch != epoch || floorErr.Floor != floor || !errors.Is(err, ErrBelowSecurityFloor) || errors.Is(err, ErrInvalid) {
					t.Fatalf("%s at floor %d: %v", name, floor, err)
				}
				if !strings.HasPrefix(err.Error(), "release_below_security_floor: ") {
					t.Fatal("error code", err)
				}
			}
			if record != nil || xrecord != nil {
				t.Fatal("a refused release returned its record")
			}
			if entries, e := os.ReadDir(parent); e != nil || len(entries) != 0 {
				t.Fatalf("%s below floor %d published %v (%v)", name, floor, entries, e)
			}
		}
	}
}

// TestMinSecurityEpochNeverMasksInvalid pins the order: authenticity and the strict
// record reader come first, so a tampered or malformed release is ErrInvalid at any
// floor, never a floor refusal.
func TestMinSecurityEpochNeverMasksInvalid(t *testing.T) {
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64", MinSecurityEpoch: 9}
	tampered := compatRelease(t, compatV2Bytes(t, 3), 0644)
	b, _ := os.ReadFile(tampered.ap)
	b[len(b)/2] ^= 1
	os.WriteFile(tampered.ap, b, 0600)
	bad := compatRelease(t, []byte(strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":03`, 1)), 0644)
	for name, f := range map[string]fixture{"tampered": tampered, "malformed": bad} {
		if _, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want); !errors.Is(e, ErrInvalid) || errors.Is(e, ErrBelowSecurityFloor) {
			t.Fatal(name, e)
		}
	}
	f := compatRelease(t, compatV2Bytes(t, 3), 0644)
	for _, floor := range []int{-1, MaxSecurityEpoch + 1} {
		w := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64", MinSecurityEpoch: floor}
		if _, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, w); !errors.Is(e, ErrInvalid) {
			t.Fatal("out-of-range floor", floor, e)
		}
		if _, _, e := ExtractWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, w, filepath.Join(protectedTestParent(t), "x")); !errors.Is(e, ErrInvalid) {
			t.Fatal("out-of-range floor extract", floor, e)
		}
	}
}

// TestDowngradeAttemptsAcrossReleases plays the REL-05 threat: the operator asserts
// the floor of the newer release they ran, and is then pointed at an older signed
// release of the same key. Each older release is refused; the newer one, and a
// backport at the same epoch, still verify.
func TestDowngradeAttemptsAcrossReleases(t *testing.T) {
	signed := func(version string, record []byte) fixture {
		f := multiFileFixture(t, []releaseFile{{"bin/node-agent", 0755, []byte("node agent\n")}})
		if record != nil {
			f = compatRelease(t, record, 0644)
		}
		f.m.Version = version
		f.sign(t)
		return f
	}
	v2 := func(version string, epoch int) []byte {
		c := compatV2Fixture(epoch)
		c.Release = version
		c.NodeRollbackFloor = "v0.1.0"
		b, e := CanonicalCompat(c)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	v1 := func(version string) []byte {
		c := compatFixture()
		c.Release = version
		c.NodeRollbackFloor = "v0.1.0"
		b, e := CanonicalCompat(c)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	floor := 2
	for _, c := range []struct {
		version string
		record  []byte
		ok      bool
	}{
		{"v1.5.0", v2("v1.5.0", 2), true},
		{"v1.4.1", v2("v1.4.1", 2), true},  // backport at the same epoch
		{"v1.4.0", v2("v1.4.0", 1), false}, // older epoch
		{"v1.3.0", v2("v1.3.0", 0), false}, // version 2 at epoch 0
		{"v1.2.0", v1("v1.2.0"), false},    // version 1 record
		{"v1.0.0", nil, false},             // no compat.json
		{"v9.0.0", v2("v9.0.0", 1), false}, // a higher version does not imply a higher epoch
	} {
		f := signed(c.version, c.record)
		_, _, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: c.version, OS: "linux", Arch: "amd64", MinSecurityEpoch: floor})
		if c.ok != (e == nil) || (!c.ok && !errors.Is(e, ErrBelowSecurityFloor)) {
			t.Fatalf("%s at floor %d: %v", c.version, floor, e)
		}
		// Without an asserted floor every one of them verifies (F3, design C2).
		if _, _, e = VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, Expectation{Version: c.version, OS: "linux", Arch: "amd64"}); e != nil {
			t.Fatal(c.version, "without a floor", e)
		}
	}
}
