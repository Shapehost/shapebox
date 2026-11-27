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
		if err == nil || r.Status != "refused" || r.Reason != "invalid_arguments" || r.Scope != "drained_archive_t3_lab_only" {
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

// teardown-apply refuses malformed invocations with a typed report that
// always names the lab-only scope (cp_unverified, lab_drill), and writes
// nothing; the decision record and the confirmation are mandatory.
func TestTeardownApplyArguments(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("a", 64)
	full := []string{"--plan", "/p", "--plan-sha256", sha, "--confirm", "host", "--install-plan", "/i", "--decision", "/d"}
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != flag {
				out = append(out, full[i], full[i+1])
			}
		}
		return out
	}
	for _, args := range [][]string{
		{},
		without("--plan"), without("--plan-sha256"), without("--confirm"), without("--install-plan"), without("--decision"),
		append(without("--plan-sha256"), "--plan-sha256", strings.ToUpper(sha)),
		append(without("--plan-sha256"), "--plan-sha256", sha[:63]),
		append(append([]string{}, full...), "--inventory-request", "/r"),
		append(append([]string{}, full...), "--force"),
		append(append([]string{}, full...), "extra"),
	} {
		var out bytes.Buffer
		err := run(append([]string{"node", "teardown-apply"}, args...), &out)
		var r teardownApplyReport
		if e := json.Unmarshal(out.Bytes(), &r); e != nil {
			t.Fatalf("report is not JSON: %q", out.String())
		}
		if err == nil || r.Status != "refused" || r.Reason != "invalid_arguments" || r.CP != "cp_unverified" || r.Use != "lab_drill" || r.Scope != "drained_archive_t3_lab_only" {
			t.Fatalf("%q: %+v %v", args, r, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("refused command wrote")
	}
	var out bytes.Buffer
	err := run(append([]string{"node", "teardown-apply"}, full...), &out)
	var r teardownApplyReport
	json.Unmarshal(out.Bytes(), &r)
	if err == nil || r.Status != "refused" {
		t.Fatal("accepted missing inputs", r)
	}
	if os.Geteuid() != 0 && r.Reason != "root_required" {
		t.Fatal(r.Reason)
	}
	if os.Geteuid() == 0 && r.Reason != "unsafe_plan" {
		t.Fatal(r.Reason)
	}
}

func TestTeardownVerifyArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"--receipt"}, {"--receipt", "/r", "x"}, {"--purge"}} {
		var out bytes.Buffer
		err := run(append([]string{"node", "teardown-verify"}, args...), &out)
		if err == nil || !strings.Contains(out.String(), `"invalid_arguments"`) {
			t.Fatalf("%q: %s %v", args, out.String(), err)
		}
	}
}
