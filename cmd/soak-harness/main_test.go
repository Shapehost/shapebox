package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/soak"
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

func TestReportRegeneratesFromRecordedRun(t *testing.T) {
	dir := t.TempDir()
	rec, err := soak.OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, phase := range []string{soak.PhaseBaseline, soak.PhaseSteady, soak.PhaseFinal} {
		rec.Sample(soak.Sample{Time: now.Add(time.Duration(i) * time.Minute), Target: "cp", Phase: phase, OK: true, Values: map[string]float64{"agents_cloud_capacity_reserved_machines": float64(i % 2), "agents_cloud_process_open_fds": 10}})
	}
	rec.Event(soak.Event{Time: now, Phase: soak.PhaseSteady, Action: "create", Outcome: "success", Seconds: 3})
	rec.Close()
	info, _ := json.Marshal(soak.RunInfo{RunID: "r1", Started: now, Tolerances: soak.Tolerances{OpenFDs: 1, ActionFailure: 0.01, ScrapeFailure: 0.01}})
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
