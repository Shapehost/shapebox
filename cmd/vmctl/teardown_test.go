package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func teardownReport(t *testing.T, args ...string) (teardownPlanReport, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"node", "teardown-plan"}, args...), &out)
	var r teardownPlanReport
	if e := json.Unmarshal(out.Bytes(), &r); e != nil {
		t.Fatalf("report is not JSON: %q", out.String())
	}
	return r, err
}

// TestTeardownPlanArguments: the command refuses with a typed report and
// writes nothing for every malformed invocation.
func TestTeardownPlanArguments(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "plan.json")
	for _, args := range [][]string{
		{},
		{"--install-plan", "/x"},
		{"--output", out},
		{"--install-plan", "/x", "--output", out, "extra"},
		{"--install-plan", "/x", "--output", out, "--inventory-request", "/r"},
		{"--install-plan", "/x", "--output", out, "--inventory-request-sha256", strings.Repeat("a", 64)},
		{"--install-plan", "/x", "--output", out, "--apply"},
	} {
		r, err := teardownReport(t, args...)
		if err == nil || r.Status != "refused" || r.Reason != "invalid_arguments" || r.Scope != "read_only_plan_t1_t2" {
			t.Fatalf("%q: %+v %v", args, r, err)
		}
	}
	r, err := teardownReport(t, "--install-plan", filepath.Join(dir, "missing.json"), "--output", out)
	if err == nil || r.Status != "refused" {
		t.Fatal("accepted a missing install plan", r)
	}
	if os.Geteuid() == 0 && r.Reason != "unsafe_install_plan" {
		t.Fatal(r.Reason)
	}
	if os.Geteuid() != 0 && r.Reason != "root_required" {
		t.Fatal(r.Reason)
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("refused command wrote output")
	}
}
