package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/soak"
)

// Preserve both the manifest and the recomputed ranks. Missing and null
// measurements would otherwise give the same numbers as these real zeros.
func TestExplicitZeroMeasurements(t *testing.T) {
	for _, tc := range []struct {
		name, file, old, replacement string
	}{
		{"zero", "", "", ""},
		{"missing duration", soak.EventsFile, `"seconds":0,`, ""},
		{"underflow duration", soak.EventsFile, `"seconds":0`, `"seconds":1e-500`},
		{"negative underflow duration", soak.EventsFile, `"seconds":0`, `"seconds":-1e-500`},
		{"rounded duration", soak.EventsFile, `"seconds":120,`, `"seconds":120.000000000000001,`},
		{"null duration", soak.EventsFile, `"seconds":0`, `"seconds":null`},
		{"duplicate duration", soak.EventsFile, `"seconds":0`, `"seconds":3,"seconds":0`},
		{"underflow gauge", soak.SamplesFile, `"zero":0`, `"zero":1e-500`},
		{"rounded gauge", soak.SamplesFile, `"large":9007199254740992`, `"large":9007199254740993`},
		{"null gauge", soak.SamplesFile, `"zero":0`, `"zero":null`},
		{"duplicate gauge", soak.SamplesFile, `"zero":0`, `"zero":1,"zero":0`},
		{"rounded steady duration", soak.ReportJSON, `"steady_seconds": 179,`, `"steady_seconds": 179.0000000000000001,`},
		{"null rank", soak.ReportJSON, `"p99_seconds": 0,`, `"p99_seconds": null,`},
		{"missing rank", soak.ReportJSON, `"p99_seconds": 0,`, ""},
		{"duplicate rank", soak.ReportJSON, `"p99_seconds": 0,`, `"p99_seconds": 1,"p99_seconds": 0,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := recording(t, nil, func(samples []soak.Sample, events []soak.Event) {
				events[1].Seconds = 0
				samples[1].Values["zero"] = 0
				samples[1].Values["large"] = 1 << 53
			})
			if tc.file != "" {
				path := filepath.Join(dir, tc.file)
				raw, err := os.ReadFile(path)
				if err != nil || !bytes.Contains(raw, []byte(tc.old)) {
					t.Fatal("missing fixture value", tc.old, err)
				}
				raw = bytes.Replace(raw, []byte(tc.old), []byte(tc.replacement), 1)
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if tc.file != soak.ReportJSON {
					run := filepath.Join(dir, soak.RunFile)
					var info soak.RunInfo
					b, err := os.ReadFile(run)
					if err != nil || json.Unmarshal(b, &info) != nil {
						t.Fatal("missing run metadata")
					}
					summary := info.Records[tc.file]
					digest := sha256.Sum256(raw)
					summary.SHA256 = hex.EncodeToString(digest[:])
					info.Records[tc.file] = summary
					b, err = json.Marshal(info)
					if err != nil || os.WriteFile(run, b, 0600) != nil {
						t.Fatal("could not update digest")
					}
				}
			}
			got, err := measure(dir, "cp")
			if tc.file != "" {
				if err == nil || got.Client != nil || got.Server != nil {
					t.Fatal("accepted incomplete measurement")
				}
				return
			}
			if err != nil || len(got.Client) != 3 || got.Client[2].Count != 1 || got.Client[2].P99 == nil || *got.Client[2].P99 != 0 {
				t.Fatal("lost explicit zero", err)
			}
		})
	}
}

func TestLatencyReportNumbersStayExact(t *testing.T) {
	actual := map[string]int64{"count": 1 << 53, "zero": 0}
	if !sameJSON(actual, jsontext.Value(`{"zero": 0, "count": 9007199254740992}`)) {
		t.Fatal("object formatting changed comparison")
	}
	for _, altered := range []string{
		`{"count":9007199254740993,"zero":0}`,
		`{"count":9007199254740992.1,"zero":0}`,
		`{"count":9007199254740992,"zero":1e-500}`,
	} {
		if sameJSON(actual, jsontext.Value(altered)) {
			t.Fatal("rounded altered measurement", altered)
		}
	}
}
