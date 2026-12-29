package serviceinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	protected "github.com/shapehost/shapebox/internal/config"
)

// Build the two encodings independently of the writer, including the LF.
func encodedPlanFixture(t *testing.T, p Plan, indent bool) []byte {
	t.Helper()
	var raw []byte
	var err error
	if indent {
		raw, err = json.MarshalIndent(p, "", "  ")
	} else {
		raw, err = json.Marshal(p)
	}
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// ASCII padding in an observed string puts the file exactly on either side
// of the bound without changing the length of the recomputed digest.
func sizedPlanFixture(t *testing.T, p Plan, indent bool, size int) Plan {
	t.Helper()
	p = SealPlan(p)
	padding := size - len(encodedPlanFixture(t, p, indent))
	if padding < 0 {
		t.Fatal("fixture already exceeds target length")
	}
	p.Snapshot.Kernel += strings.Repeat("x", padding)
	p = SealPlan(p)
	if err := ValidatePlan(p); err != nil || len(encodedPlanFixture(t, p, indent)) != size {
		t.Fatal("invalid boundary fixture", err)
	}
	return p
}

func TestPlanFileEncoding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		plan   Plan
		indent bool
	}{
		{"existing", fixturePlan(), true},
		{"indented limit", sizedPlanFixture(t, fixturePlan(), true, 16384), true},
		{"indented one over", sizedPlanFixture(t, fixturePlan(), true, 16385), false},
		{"compact limit", sizedPlanFixture(t, fixturePlan(), false, 16384), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plan.json")
			var report bytes.Buffer
			if err := WritePlanAndReport(path, tc.plan, &report); err != nil {
				t.Fatal(err)
			}
			raw, err := protected.ReadSecret(path)
			if err != nil || !bytes.Equal(raw, encodedPlanFixture(t, tc.plan, tc.indent)) || !bytes.Equal(raw, report.Bytes()) {
				t.Fatal("file or report differs from expected bytes", err)
			}
			got, err := ParsePlan(raw)
			if err != nil || !reflect.DeepEqual(got, tc.plan) {
				t.Fatal("plan or digest changed", err)
			}
			report.Reset()
			if err := WritePlanAndReport(path, fixturePlan(), &report); err == nil || report.Len() != 0 {
				t.Fatal("reported success for an existing file")
			}
			if after, err := protected.ReadSecret(path); err != nil || !bytes.Equal(after, raw) {
				t.Fatal("changed the original file", err)
			}
		})
	}
}

func TestPlanFileRefusal(t *testing.T) {
	oversize := sizedPlanFixture(t, fixturePlan(), false, 16385)
	if _, err := ParsePlan(encodedPlanFixture(t, oversize, false)); err == nil {
		t.Fatal("reader accepted an oversized compact file")
	}
	tampered := sizedPlanFixture(t, fixturePlan(), true, 16385)
	tampered.Account.UID++
	tampered.Digest = planHash(tampered)
	for _, p := range []Plan{oversize, tampered} {
		path := filepath.Join(t.TempDir(), "plan.json")
		var report bytes.Buffer
		if err := WritePlanAndReport(path, p, &report); err == nil || report.Len() != 0 {
			t.Fatal("invalid or oversized plan reported")
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected file after refusal", err)
		}
	}
}

func fillTwoNICForwarding(s *ForwardingSnapshot) {
	// Linux PCI network names repeat once per IPv4 conf entry.
	s.Interfaces = map[string]int{"lo": 1, "enp129s0f0np0": 2, "enp129s0f1np1": 3}
	s.Values = map[string]int{"ip_forward": 0}
	for _, name := range []string{"all", "default", "lo", "enp129s0f0np0", "enp129s0f1np1"} {
		for _, key := range confKeys {
			s.Values[name+"/"+key] = 0
		}
	}
}

func TestPlanFileTwoNIC(t *testing.T) {
	p := retirementFixture()
	p.Config.Installer.EnableService = true
	p.Config.ManagedIPv4Forwarding = true
	s := forwardingFixture()
	fillTwoNICForwarding(&s)
	p.Snapshot.BootID, p.Snapshot.Kernel = s.BootID, s.Kernel
	p.Snapshot.FilesystemUUID = "11111111-2222-3333-4444-555555555555"
	p.Forwarding = &ForwardingPlan{Before: s}
	p = SealPlan(p)
	raw, err := PlanFileBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(encodedPlanFixture(t, p, true)); n <= maxJSON || !bytes.Equal(raw, encodedPlanFixture(t, p, false)) {
		t.Fatalf("two-interface fixture did not exercise the compact encoding (indented %d, file %d)", n, len(raw))
	}
	got, err := ParsePlan(raw)
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatal("two-interface inventory changed", err)
	}
}

type shortPlanReport struct{}

func (shortPlanReport) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestPlanFileReportFailure(t *testing.T) {
	p := sizedPlanFixture(t, fixturePlan(), true, 16385)
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := WritePlanAndReport(path, p, shortPlanReport{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("expected report error", err)
	}
	raw, err := protected.ReadSecret(path)
	if err != nil || !bytes.Equal(raw, encodedPlanFixture(t, p, false)) {
		t.Fatal("lost the original plan after report failure", err)
	}
}
