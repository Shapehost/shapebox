package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/soak"
)

func TestUsageAndConfigCheck(t *testing.T) {
	var out bytes.Buffer
	if code, err := run(nil, &out); code != 2 || err == nil {
		t.Fatal("missing subcommand accepted")
	}
	if code, _ := run([]string{"bogus"}, &out); code != 2 {
		t.Fatal("unknown subcommand accepted")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "c.json")
	os.WriteFile(cfg, []byte(`{"origin":"https://cp.example.test","state_directory":"/tmp/s","email":"a@b","password_file":"/tmp/pw","project":"p","template":"t","output_directory":"/tmp/o","duration":"72h","workers":4,"max_machines":8,"mix":{"create":1},"targets":[{"name":"cp","url":"http://127.0.0.1:9464/metrics"}]}`), 0o600)
	if code, err := run([]string{"check-config", "--config", cfg}, &out); code != 0 || err != nil {
		t.Fatal(code, err)
	}
}

func recordedMetrics(reserved float64) map[string]float64 {
	return map[string]float64{
		"shapebox_capacity_reserved_machines":    reserved,
		"shapebox_process_open_fds":              10,
		"shapebox_go_goroutines":                 4,
		"shapebox_process_resident_memory_bytes": 1 << 20,
		"shapebox_go_gc_pause_p99_seconds":       0,
	}
}

func TestReportRegeneratesFromRecordedRun(t *testing.T) {
	dir := t.TempDir()
	rec, err := soak.OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, phase := range []string{soak.PhaseBaseline, soak.PhaseSteady, soak.PhaseFinal} {
		rec.Sample(soak.Sample{Time: now.Add(time.Duration(i) * time.Minute), Target: "cp", Phase: phase, OK: true, Values: recordedMetrics(float64(i % 2))})
	}
	rec.Event(soak.Event{Time: now.Add(time.Minute), Phase: soak.PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success", Seconds: 3})
	rec.Event(soak.Event{Time: now.Add(2 * time.Minute), Phase: soak.PhaseDrain, Action: "drain_delete", Machine: "m00001", Outcome: "success"})
	rec.Close()
	info, _ := json.Marshal(soak.RunInfo{RunID: "r1", Started: now, SteadyStart: now.Add(time.Minute), DrainStart: now.Add(2 * time.Minute), Finished: now.Add(2 * time.Minute), Duration: soak.Duration{Duration: time.Minute}, Targets: []string{"cp"}, Tolerances: soak.Tolerances{OpenFDs: 1, ActionFailure: 0.01, ScrapeFailure: 0.01}})
	os.WriteFile(filepath.Join(dir, soak.RunFile), info, 0o600)
	var out bytes.Buffer
	code, err := run([]string{"report", "--run", dir}, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "# Soak report r1: PASS") {
		t.Fatalf("code=%d err=%v\n%s", code, err, out.String())
	}
	out.Reset()
	if code, err = run([]string{"report", "--run", dir, "--format", "json"}, &out); err != nil || code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("json report: %d %v", code, err)
	}
}

// recordRun writes a clean run directory with run ID id whose phases are at
// minute offsets from base.
func recordRun(t *testing.T, dir, id string, base time.Time, reserved float64) {
	t.Helper()
	rec, err := soak.OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, phase := range []string{soak.PhaseBaseline, soak.PhaseSteady, soak.PhaseFinal} {
		rec.Sample(soak.Sample{Time: base.Add(time.Duration(i) * time.Minute), Target: "cp", Phase: phase, OK: true, Values: recordedMetrics(reserved * float64(i%2))})
	}
	rec.Event(soak.Event{Time: base.Add(time.Minute), Phase: soak.PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success", Seconds: 3})
	rec.Event(soak.Event{Time: base.Add(90 * time.Second), Phase: soak.PhaseDrain, Action: "drain_delete", Machine: "m00001", Outcome: "success"})
	rec.Close()
	info, _ := json.Marshal(soak.RunInfo{RunID: id, Started: base, Duration: soak.Duration{Duration: time.Minute}, Targets: []string{"cp"}, SteadyStart: base.Add(30 * time.Second), DrainStart: base.Add(90 * time.Second), Finished: base.Add(2 * time.Minute), Tolerances: soak.Tolerances{OpenFDs: 1, ActionFailure: 0.01, ScrapeFailure: 0.01}})
	os.WriteFile(filepath.Join(dir, soak.RunFile), info, 0o600)
}

func TestCombineCommand(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "ra", now, 1)
	recordRun(t, b, "rb", now.Add(10*time.Second), 1)
	var out bytes.Buffer
	code, err := run([]string{"combine", "--run", a, "--run", b}, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "# Soak report combined: PASS") || !strings.Contains(out.String(), "Combined runs: ra, rb") {
		t.Fatalf("code=%d err=%v\n%s", code, err, out.String())
	}
	dir := filepath.Join(t.TempDir(), "combined")
	out.Reset()
	code, err = run([]string{"combine", "--run", a, "--run", b, "--out", dir, "--format", "json"}, &out)
	var rep soak.Report
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &rep) != nil || strings.Join(rep.Runs, ",") != "ra,rb" {
		t.Fatalf("json: %d %v\n%s", code, err, out.String())
	}
	for _, f := range []string{soak.ReportJSON, soak.ReportMD} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s", f)
		}
	}
	for _, bad := range [][]string{
		{"combine", "--run", a},
		{"combine", "--run", a, "--run", b, "--format", "xml"},
		{"combine", "--run", a, "--run", b, "--out", a},
		{"combine", "--run", a, "--run", a},
		{"combine", "--run", ""},
		{"report", "--run", a, "--run", b},
	} {
		if code, err := run(bad, &out); code != 2 || err == nil {
			t.Fatalf("%v: code %d err %v", bad, code, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(a, soak.ReportMD)); b != nil {
		t.Fatal("--out equal to a run directory wrote into it")
	}
	// A leak across both runs fails with exit 1.
	d := filepath.Join(t.TempDir(), "d")
	recordRun(t, d, "rd", now.Add(20*time.Second), 0)
	samples, _ := soak.ReadSamples(d)
	for i := range samples {
		if samples[i].Phase == soak.PhaseFinal {
			samples[i].Values["shapebox_capacity_reserved_machines"] = 4
		}
	}
	f, _ := os.Create(filepath.Join(d, soak.SamplesFile))
	for _, s := range samples {
		raw, _ := json.Marshal(s)
		f.Write(append(raw, '\n'))
	}
	f.Close()
	if code, err := run([]string{"combine", "--run", a, "--run", d}, &out); code != 1 || err != nil {
		t.Fatalf("leak: code %d err %v", code, err)
	}
}

func TestInventoryCommands(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "sys/class/net/tap0"), 0o700)
	os.WriteFile(filepath.Join(root, "sys/class/net/tap0/tun_flags"), []byte("0x1002\n"), 0o600)
	var out bytes.Buffer
	code, err := run([]string{"inventory", "--root", root, "--node", "lab02"}, &out)
	var inv soak.Inventory
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &inv) != nil || inv.Node != "lab02" || strings.Join(inv.Objects[soak.KindTap], ",") != "tap0" {
		t.Fatalf("inventory: %d %v\n%s", code, err, out.String())
	}
	dir := t.TempDir()
	base, final := filepath.Join(dir, "lab02.baseline.json"), filepath.Join(dir, "lab02.final.json")
	if code, err := run([]string{"inventory", "--root", root, "--node", "lab02", "--out", base}, &out); code != 0 || err != nil {
		t.Fatalf("inventory --out: %d %v", code, err)
	}
	if info, err := os.Stat(base); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("inventory file: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	run([]string{"inventory", "--root", root, "--node", "lab02", "--out", final}, &out)
	out.Reset()
	code, err = run([]string{"inventory-compare", "--baseline", base, "--final", final}, &out)
	var d soak.InventoryDiff
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &d) != nil || d.Status != soak.InventoryPass {
		t.Fatalf("compare clean: %d %v\n%s", code, err, out.String())
	}
	os.MkdirAll(filepath.Join(root, "sys/class/net/tap1"), 0o700)
	os.WriteFile(filepath.Join(root, "sys/class/net/tap1/tun_flags"), []byte("0x1002\n"), 0o600)
	time.Sleep(2 * time.Millisecond)
	run([]string{"inventory", "--root", root, "--node", "lab02", "--out", final}, &out)
	out.Reset()
	code, err = run([]string{"inventory-compare", "--baseline", base, "--final", final}, &out)
	if err != nil || code != 1 || json.Unmarshal(out.Bytes(), &d) != nil || d.Status != soak.InventoryLeaked || strings.Join(d.Leaked[soak.KindTap], ",") != "tap1" {
		t.Fatalf("compare leaked: %d %v\n%s", code, err, out.String())
	}
	out.Reset()
	code, _ = run([]string{"inventory-compare", "--baseline", final, "--final", base}, &out)
	if json.Unmarshal(out.Bytes(), &d) != nil || code != 1 || d.Status != soak.InventoryIncomplete {
		t.Fatalf("compare reversed: %d %s", code, out.String())
	}
	for _, bad := range [][]string{
		{"inventory", "--root", root},
		{"inventory", "--root", root, "--node", "a/b"},
		{"inventory-compare", "--baseline", base},
		{"inventory-compare", "--baseline", base, "--final", filepath.Join(dir, "missing.json")},
		{"inventory", "--node", "n", "extra"},
	} {
		if code, err := run(bad, &out); code != 2 || err == nil {
			t.Fatalf("%v: code %d err %v", bad, code, err)
		}
	}
}

func TestInventoryOfNodeRequiresRoot(t *testing.T) {
	defer func(f func() int) { geteuid = f }(geteuid)
	var out bytes.Buffer
	for _, root := range []string{"/", "//", "/."} {
		geteuid = func() int { return 1000 }
		if code, err := run([]string{"inventory", "--root", root, "--node", "lab02"}, &out); code != 2 || err == nil || !strings.Contains(err.Error(), "must run as root") {
			t.Fatalf("non-root inventory of %q: %d %v", root, code, err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("refused inventory wrote output: %s", out.String())
	}
	// A fixture root needs no privilege; root may inventory the node.
	geteuid = func() int { return 1000 }
	if code, err := run([]string{"inventory", "--root", t.TempDir(), "--node", "lab02"}, &out); code != 0 || err != nil {
		t.Fatalf("fixture inventory as non-root: %d %v", code, err)
	}
	geteuid = func() int { return 0 }
	out.Reset()
	if code, err := run([]string{"inventory", "--node", "lab02"}, &out); code != 0 || err != nil || !strings.Contains(out.String(), `"node": "lab02"`) {
		t.Fatalf("root inventory of /: %d %v", code, err)
	}
}

func TestOptional72HourCoverage(t *testing.T) {
	now := time.Now().UTC()
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "a", now, 1)
	recordRun(t, b, "b", now, 1)
	for _, args := range [][]string{{"report", "--run", a}, {"combine", "--run", a, "--run", b}} {
		var out bytes.Buffer
		code, err := run(append(args, "--coverage-72h-max-gap", "3m", "--format", "json"), &out)
		var rep soak.Report
		if code != 1 || err != nil || json.Unmarshal(out.Bytes(), &rep) != nil || rep.Pass ||
			rep.Observation == nil || rep.Observation.MaxGap != 3*time.Minute || rep.Observation.Shared != time.Minute ||
			!strings.Contains(out.String(), "observation_72h") {
			t.Fatal("pilot counted as 72-hour coverage", code, err)
		}
	}
	for _, args := range [][]string{
		{"report", "--run", a, "--coverage-72h-max-gap", "0"},
		{"report", "--run", a, "--coverage-72h-max-gap", "72h"},
		{"report", "--run", a, "--coverage-72h-max-gap", "2m", "--coverage-72h-max-gap", "3m"},
		{"run", "--coverage-72h-max-gap", "3m"},
	} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid option", args)
		}
	}
}

func TestPlanNoContact(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	if err := os.WriteFile(path, []byte(`{"origin":"https://cp.example.test","state_directory":"/tmp/s","email":"a@b","password_file":"/tmp/absent","project":"p","template":"t","output_directory":"/tmp/o","duration":"72h","workers":2,"max_machines":4,"mix":{"create":1},"targets":[{"name":"cp","url":"http://127.0.0.1:1/metrics"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := run([]string{"plan", "--config", path, "--start-spread", "3m"}, &out)
	var p soak.SchedulePlan
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &p) != nil || p.Shared.Duration != 72*time.Hour-3*time.Minute || p.Shared72 || strings.Contains(out.String(), "example.test") || strings.Contains(out.String(), "a@b") {
		t.Fatal(code, err, out.String())
	}
}

func TestRequireSnapshotPressureOverlap(t *testing.T) {
	now := time.Now().UTC()
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "a", now, 1)
	recordRun(t, b, "b", now, 1)
	const option = "--require-snapshot-pressure-overlap"
	for _, args := range [][]string{{"report", "--run", a}, {"combine", "--run", a, "--run", b}} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 0 || err != nil || strings.Contains(out.String(), "run_snapshot_pressure_overlap") {
			t.Fatal("default replay changed", code, err)
		}
		out.Reset()
		code, err := run(append(args, option, "--format", "json"), &out)
		var rep soak.Report
		if code != 1 || err != nil || json.Unmarshal(out.Bytes(), &rep) != nil || rep.Pass ||
			!strings.Contains(out.String(), "run_snapshot_pressure_overlap") {
			t.Fatal("accepted replay without snapshot waits", code, err)
		}
		out.Reset()
		code, err = run(append(args, option, "--coverage-72h-max-gap", "3m"), &out)
		if code != 1 || err != nil || !strings.Contains(out.String(), "observation_72h") ||
			!strings.Contains(out.String(), "run_snapshot_pressure_overlap") {
			t.Fatal("missing explicit replay checks", code, err)
		}
	}
	for _, args := range [][]string{
		{"report", "--run", a, option, option},
		{"report", "--run", a, option + "=false"},
		{"run", option}, {"plan", option},
	} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid option", args)
		}
	}
}

func TestBrowserGapOption(t *testing.T) {
	now := time.Now().UTC()
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "a", now, 1)
	recordRun(t, b, "b", now, 1)
	for _, args := range [][]string{{"report", "--run", a}, {"combine", "--run", a, "--run", b}} {
		var out bytes.Buffer
		code, err := run(append(args, "--browser-max-gap", "1m"), &out)
		if err != nil || code != 1 || !strings.Contains(out.String(), "browser_coverage") {
			t.Fatal("no browser workload", code, err)
		}
	}
	for _, args := range [][]string{{"report", "--run", a, "--browser-max-gap", "0"}, {"report", "--run", a, "--browser-max-gap", "1s", "--browser-max-gap", "1m"}, {"run", "--browser-max-gap", "1s"}} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal(args)
		}
	}
}

func TestCheckpointGapOption(t *testing.T) {
	now := time.Now().UTC()
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "a", now, 1)
	recordRun(t, b, "b", now, 1)
	for _, args := range [][]string{{"report", "--run", a}, {"combine", "--run", a, "--run", b}} {
		var out bytes.Buffer
		code, err := run(append(args, "--checkpoint-max-gap", "1m"), &out)
		if err != nil || code != 1 || !strings.Contains(out.String(), "checkpoint_coverage") {
			t.Fatal("no checkpoint workload", code, err)
		}
	}
	for _, args := range [][]string{{"report", "--run", a, "--checkpoint-max-gap", "0"}, {"report", "--run", a, "--checkpoint-max-gap", "1s", "--checkpoint-max-gap", "1m"}, {"run", "--checkpoint-max-gap", "1s"}} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal(args)
		}
	}
}

func TestPressureGapOption(t *testing.T) {
	now := time.Now().UTC()
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	recordRun(t, a, "a", now, 1)
	recordRun(t, b, "b", now, 1)
	for _, args := range [][]string{{"report", "--run", a}, {"combine", "--run", a, "--run", b}} {
		var out bytes.Buffer
		code, err := run(append(args, "--pressure-max-gap", "1m"), &out)
		if err != nil || code != 1 || !strings.Contains(out.String(), "pressure_coverage") {
			t.Fatal("no pressure workload", code, err)
		}
	}
	for _, args := range [][]string{{"report", "--run", a, "--pressure-max-gap", "0"}, {"report", "--run", a, "--pressure-max-gap", "1s", "--pressure-max-gap", "1m"}, {"run", "--pressure-max-gap", "1s"}} {
		var out bytes.Buffer
		if code, err := run(args, &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal(args)
		}
	}
}
