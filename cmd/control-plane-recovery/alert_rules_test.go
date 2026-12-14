package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/metrics/rulecheck"
)

// The backup alerts use Prometheus up for the dedicated backup job and
// gauges from the textfile. A renamed gauge fails here instead of silently
// disabling a backup alert (OPS-03, OPS-04). The exposition is rendered from
// a failed run's status, which still writes every family.
func TestBackupAlertRules(t *testing.T) {
	families, text := backupTextfileFamilies(t)
	n, problems, err := rulecheck.CheckFile("../../packaging/prometheus/backup-alerts.yml", families, rulecheck.Options{Component: "control-plane-backup", Job: "shapebox-backup", RepoRoot: "../..", Exposition: text})
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("parsed %d backup alert rules, want 8", n)
	}
	for _, p := range problems {
		t.Error(p)
	}
	// Every gauge the job writes is alerted on or documented as context; a
	// new gauge must be added here deliberately.
	if got := len(families); got != 14 {
		t.Fatalf("backup textfile has %d families, want 14", got)
	}
}

// The backup dashboard may query only the gauges the scheduled job writes,
// selects no job (the textfile is scraped through any node_exporter job), and
// charts every gauge (OPS-03, OPS-04).
func TestBackupDashboard(t *testing.T) {
	families, text := backupTextfileFamilies(t)
	s, problems, err := rulecheck.CheckDashboardFile("../../packaging/grafana/backup.json", families, rulecheck.DashboardOptions{Exposition: text})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if s.Panels < 5 {
		t.Fatalf("only %d panels", s.Panels)
	}
	for _, f := range families {
		if !s.Families[f.Name] {
			t.Errorf("gauge %s has no panel", f.Name)
		}
	}
}

// backupTextfileFamilies returns the families the scheduled job's textfile
// carries and the textfile of a failed run, which still writes every family.
func backupTextfileFamilies(t *testing.T) ([]metrics.FamilyInfo, []byte) {
	t.Helper()
	now := time.Now().UTC()
	st := cprecovery.ScheduleStatus{StartedAt: now, FinishedAt: now.Add(time.Minute), Success: false, FailedStage: "verify_restore",
		Offsite: cprecovery.OffsiteStatus{Configured: true, Result: "skipped"}, Retention: cprecovery.RetentionStatus{MaxBytes: 1 << 30}}
	r := cprecovery.BackupMetrics(st)
	if r.Refused() != 0 {
		t.Fatal("backup metrics refused a series")
	}
	text, err := cprecovery.BackupTextfile(st)
	if err != nil {
		t.Fatal(err)
	}
	// The rules may name only what the textfile carries.
	var families []metrics.FamilyInfo
	for _, f := range r.Families() {
		if strings.HasPrefix(f.Name, cprecovery.BackupMetricPrefix) {
			families = append(families, f)
		}
	}
	if bytes.Contains(text, []byte("shapebox_metrics_series")) {
		t.Fatal("textfile carries the registry's own families")
	}
	return families, text
}
