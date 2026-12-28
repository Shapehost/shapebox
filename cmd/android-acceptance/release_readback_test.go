package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidacceptance"
)

func TestReleaseReadback(t *testing.T) {
	bundle, err := os.ReadFile("../../docs/reports/evidence/android-acceptance-feb90b5/acceptance-receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(bundle, &receipt); err != nil {
		t.Fatal(err)
	}
	probe := receipt.Files["acceptance-inputs/android-api-probe.apk"]
	if !hex64.MatchString(probe) || probe != releaseProbeSHA256 {
		t.Fatal("release probe pin differs from the acceptance bundle")
	}
	// A self-consistent substitute remains valid for development runs.
	cfg, apk, err := loadConfig(fixture(t, nil))
	if err != nil || cfg.APKSHA256 != sum(apk) || cfg.APKSHA256 == probe {
		t.Fatal("invalid development probe fixture", err)
	}

	if verifyReleaseProbe(cfg.APKSHA256) != errReleaseProbe || verifyReleaseProbe(probe) != nil {
		t.Fatal("release must accept only the reviewed launcher digest")
	}

	rev := strings.Repeat("a1", 20)
	review := sum([]byte("independent format 4 review"))
	info := &debug.BuildInfo{
		GoVersion: "go1.27.3",
		Path:      "github.com/shapehost/shapebox/cmd/android-acceptance",
		Settings: []debug.BuildSetting{
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: rev},
			{Key: "vcs.modified", Value: "false"},
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "-trimpath", Value: "true"},
		},
	}
	// The Python producer sorts these ASCII keys, emits compact JSON and
	// appends one LF. Construct its wire format independently of the decoder.
	fields := map[string]any{
		"control_plane_sha256": sum([]byte("control plane")),
		"cycles":               2,
		"data_disk_sha256":     sum([]byte("data disk")),
		"guest_agent_sha256":   sum([]byte("guest agent")),
		"qualified":            false,
		"rev":                  rev,
		"review_sha256":        review,
		"root_sha256":          sum([]byte("root disk")),
		"version":              1,
	}
	encode := func(doc map[string]any) []byte {
		t.Helper()
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	change := func(key string, value any) []byte {
		doc := maps.Clone(fields)
		doc[key] = value
		return encode(doc)
	}
	for _, cycles := range []int{2, 100} {
		raw := change("cycles", cycles)
		got, err := verifyReleaseReadback(raw, sum(raw), review, cycles, info)
		if err != nil {
			t.Fatal("refused canonical readback", cycles, err)
		}
		encoded, err := json.Marshal(got)
		var values map[string]any
		if err != nil || json.Unmarshal(encoded, &values) != nil || !bytes.Equal(encode(values), raw) {
			t.Fatal("lost verified release fields", cycles)
		}
	}

	raw := encode(fields)
	reject := func(name string, body []byte, pin, witness string, cycles int, build *debug.BuildInfo) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := verifyReleaseReadback(body, pin, witness, cycles, build); err == nil {
				t.Fatal("accepted invalid release readback")
			}
		})
	}
	reject("wrong_pin", raw, sum([]byte("other readback")), review, 2, info)
	reject("wrong_review", raw, sum(raw), sum([]byte("other review")), 2, info)
	reject("cycle_mismatch", raw, sum(raw), review, 100, info)
	other := change("cycles", 3)
	reject("unsupported_cycles", other, sum(other), review, 3, info)
	reject("no_build", raw, sum(raw), review, 2, nil)
	wrongCompiler := *info
	wrongCompiler.GoVersion = ""
	reject("missing_toolchain", raw, sum(raw), review, 2, &wrongCompiler)
	wrongCompiler.GoVersion = "go1.27.2"
	reject("wrong_toolchain", raw, sum(raw), review, 2, &wrongCompiler)
	wrongPath := *info
	wrongPath.Path += "/other"
	reject("wrong_driver", raw, sum(raw), review, 2, &wrongPath)

	// Re-pin each mutation so a digest mismatch cannot hide a decoder bug.
	invalid := func(name string, body []byte) {
		reject(name, body, sum(body), review, 2, info)
	}
	for key, value := range fields {
		doc := maps.Clone(fields)
		delete(doc, key)
		invalid("missing/"+key, encode(doc))
		invalid("null/"+key, change(key, nil))
		pair := string(encode(map[string]any{key: value}))
		member := pair[1 : len(pair)-2]
		invalid("duplicate/"+key, []byte(strings.Replace(string(raw), member, member+","+member, 1)))
		if strings.HasSuffix(key, "_sha256") {
			invalid("bad_digest/"+key, change(key, strings.Repeat("g", 64)))
		}
	}
	invalid("qualified", change("qualified", true))
	invalid("string_false", change("qualified", "false"))
	invalid("numeric_false", change("qualified", 0))
	invalid("unknown", change("extra", false))
	invalid("version", change("version", 2))
	invalid("no_lf", raw[:len(raw)-1])
	invalid("extra_lf", append(bytes.Clone(raw), '\n'))
	invalid("leading_space", append([]byte(" "), raw...))
	invalid("trailing_json", append(bytes.Clone(raw), '{', '}', '\n'))
	invalid("out_of_order", []byte(strings.Replace(string(raw), `"qualified":false,"rev":"`+rev+`"`, `"rev":"`+rev+`","qualified":false`, 1)))

	badDigest := strings.Repeat("x", 64)
	malformed := change("review_sha256", badDigest)
	reject("malformed_matching_review", malformed, sum(malformed), badDigest, 2, info)
	wrong := map[string]string{
		"vcs": "hg", "vcs.revision": strings.Repeat("b2", 20), "vcs.modified": "true",
		"GOOS": "darwin", "GOARCH": "arm64", "CGO_ENABLED": "1", "-trimpath": "false",
	}
	for i, setting := range info.Settings {
		build := *info
		build.Settings = slices.Delete(slices.Clone(info.Settings), i, i+1)
		reject("missing_build/"+setting.Key, raw, sum(raw), review, 2, &build)
		build.Settings = append(slices.Clone(info.Settings), setting)
		reject("duplicate_build/"+setting.Key, raw, sum(raw), review, 2, &build)
		build.Settings = slices.Clone(info.Settings)
		build.Settings[i].Value = wrong[setting.Key]
		reject("wrong_build/"+setting.Key, raw, sum(raw), review, 2, &build)
		if setting.Key == "vcs.revision" {
			build.Settings[i].Value = rev[:12]
			short := change("rev", rev[:12])
			reject("matching_short_rev", short, sum(short), review, 2, &build)
		}
	}
}

func TestReleaseCoverage(t *testing.T) {
	kotlin := androidacceptance.App{Package: "com.agentscloud.kotlindurable", Kind: androidacceptance.AppDurable}
	jni := androidacceptance.App{Package: "com.agentscloud.jnidurable", Kind: androidacceptance.AppDurable}
	mislabeled := jni
	mislabeled.Kind = androidacceptance.AppABIRefused
	if err := requireReleaseCoverage(nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		apps []androidacceptance.App
		ok   bool
	}{
		{"both", []androidacceptance.App{kotlin, jni}, true},
		{"reversed", []androidacceptance.App{jni, kotlin}, true},
		{"missing_jni", []androidacceptance.App{kotlin}, false},
		{"missing_kotlin", []androidacceptance.App{jni}, false},
		{"relabeled", []androidacceptance.App{kotlin, mislabeled}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requireReleaseCoverage(&androidacceptance.M604{Apps: tc.apps})
			if (err == nil) != tc.ok {
				t.Fatalf("want accepted=%t, got error %v", tc.ok, err)
			}
		})
	}
}
