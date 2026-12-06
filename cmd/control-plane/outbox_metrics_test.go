package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/metrics/rulecheck"
)

// OPS-12 O1: the retention table gauges carry exactly the snapshot's
// tables, drop a series whose estimate is unknown, and are replaced by each
// snapshot. O2: the threshold gauge is NaN until outbox_alert_table_bytes is
// set, so AgentsCloudOutboxTableLarge cannot fire by default.
func TestRetentionTableMetricsAndOutboxThreshold(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	out := scrape(t, m)
	if !strings.Contains(out, "agents_cloud_outbox_alert_table_bytes NaN\n") || strings.Contains(out, "agents_cloud_database_table_bytes{") {
		t.Fatalf("before the first snapshot:\n%s", out)
	}
	m.setOutboxAlertTableBytes(0)
	if out = scrape(t, m); !strings.Contains(out, "agents_cloud_outbox_alert_table_bytes NaN\n") {
		t.Fatalf("unset threshold is not NaN:\n%s", out)
	}
	m.setOutboxAlertTableBytes(1 << 30)
	if out = scrape(t, m); !strings.Contains(out, "agents_cloud_outbox_alert_table_bytes 1.073741824e+09\n") {
		t.Fatalf("threshold not exported in bytes:\n%s", out)
	}
	rows, age, otherRows := 120000.0, 42.5, 3.0
	m.refreshOnce(context.Background(), fakeSource{counts: machines.ObservabilityCounts{Tables: []machines.TableSize{
		{Table: "outbox_events", Bytes: 5 << 30, RowsEstimated: &rows, StatsAgeSeconds: &age},
		{Table: "machine_runtime_observations", Bytes: 7 << 20},
		{Table: "other", Bytes: 1, RowsEstimated: &otherRows},
	}}})
	out = scrape(t, m)
	for _, want := range []string{
		`agents_cloud_database_table_bytes{table="outbox_events"} 5.36870912e+09` + "\n",
		`agents_cloud_database_table_bytes{table="machine_runtime_observations"} 7.340032e+06` + "\n",
		`agents_cloud_database_table_bytes{table="other"} 1` + "\n",
		`agents_cloud_database_table_rows_estimated{table="outbox_events"} 120000` + "\n",
		`agents_cloud_database_table_rows_estimated{table="other"} 3` + "\n",
		`agents_cloud_database_table_stats_age_seconds{table="outbox_events"} 42.5` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// Never analyzed: no estimate and no age, rather than a 0 that reads as
	// an empty table or a fresh estimate.
	for _, absent := range []string{`agents_cloud_database_table_rows_estimated{table="machine_runtime_observations"}`, `agents_cloud_database_table_stats_age_seconds{table="machine_runtime_observations"}`} {
		if strings.Contains(out, absent) {
			t.Fatalf("unknown value exported as %s:\n%s", absent, out)
		}
	}
	m.apply(machines.ObservabilityCounts{Tables: []machines.TableSize{{Table: "outbox_events", Bytes: 9}}}, time.Now())
	out = scrape(t, m)
	if !strings.Contains(out, `agents_cloud_database_table_bytes{table="outbox_events"} 9`+"\n") || strings.Contains(out, `table="machine_runtime_observations"`) || strings.Contains(out, `agents_cloud_database_table_rows_estimated{`) || strings.Contains(out, `agents_cloud_database_table_stats_age_seconds{`) {
		t.Fatalf("table series not replaced:\n%s", out)
	}
	if !strings.Contains(out, "agents_cloud_outbox_alert_table_bytes 1.073741824e+09\n") {
		t.Fatal("a snapshot reset the configured threshold")
	}
	var nilMetrics *controlPlaneMetrics
	nilMetrics.setOutboxAlertTableBytes(1)
}

// The O2 rule compares the outbox table, and only it, with the configured
// threshold, over an hour, at warning level (docs/design/outbox-retention.md
// §4.2). promtool covers its behavior; this pins the shape in go test too.
func TestOutboxTableLargeRuleShape(t *testing.T) {
	rules, err := rulecheck.ParseFile("../../packaging/prometheus/control-plane-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, r := range rules {
		if r.Alert != "AgentsCloudOutboxTableLarge" {
			continue
		}
		found++
		if r.Expr != `agents_cloud_database_table_bytes{table="outbox_events"} > ignoring(table) agents_cloud_outbox_alert_table_bytes` || r.For != "1h" || r.Labels["severity"] != "warning" {
			t.Fatalf("rule %+v", r)
		}
	}
	if found != 1 {
		t.Fatalf("found %d AgentsCloudOutboxTableLarge rules", found)
	}
}

// run() has no unit test (it needs PostgreSQL, TLS files and a listener), so
// this pins the O2 wiring at the source: run() passes the configured
// outbox_alert_table_bytes to the metrics exactly once, right where the
// metrics are built.
func TestRunWiresOutboxAlertThreshold(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	ast.Inspect(file, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "setOutboxAlertTableBytes" {
			var b strings.Builder
			if err := printer.Fprint(&b, fset, c); err != nil {
				t.Fatal(err)
			}
			calls = append(calls, b.String())
		}
		return true
	})
	if len(calls) != 1 || calls[0] != "observability.setOutboxAlertTableBytes(cfg.OutboxAlertTableBytes)" {
		t.Fatalf("threshold wiring %q", calls)
	}
}
