package rulecheck

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/metrics"
)

const sampleDashboard = `{
  "title": "Example",
  "uid": "agents-cloud-example",
  "templating": {"list": [
    {"name": "datasource", "type": "datasource", "query": "prometheus"},
    {"name": "instance", "type": "query", "datasource": {"type": "prometheus", "uid": "${datasource}"},
     "query": {"query": "label_values(example_requests_total{job=\"example\"}, instance)", "refId": "v"}}
  ]},
  "panels": [
    {"id": 1, "type": "row", "title": "Traffic", "panels": []},
    {"id": 2, "type": "timeseries", "title": "Requests", "datasource": {"type": "prometheus", "uid": "${datasource}"},
     "targets": [
       {"refId": "A", "datasource": {"type": "prometheus", "uid": "${datasource}"}, "expr": "sum by (status_class) (rate(example_requests_total{job=\"example\", instance=~\"$instance\"}[$__rate_interval]))", "legendFormat": "{{status_class}}"},
       {"refId": "B", "datasource": {"type": "prometheus", "uid": "${datasource}"}, "expr": "histogram_quantile(0.95, sum by (le, step) (rate(example_seconds_bucket{job=\"example\", instance=~\"${instance}\"}[$__rate_interval])))", "legendFormat": "p95 {{step}}"}
     ]},
    {"id": 3, "type": "stat", "title": "Up", "datasource": {"type": "prometheus", "uid": "${datasource}"},
     "targets": [{"refId": "A", "expr": "up{job=\"example\", instance=~\"$instance\"}", "legendFormat": "{{instance}}"}]}
  ]
}`

const sampleExposition = "example_requests_total{status_class=\"2xx\"} 1\nexample_requests_total{status_class=\"5xx\"} 0\nexample_seconds_bucket{step=\"x\",le=\"1\"} 0\n"

func dashboardFixture(t *testing.T) []metrics.FamilyInfo {
	t.Helper()
	r := metrics.NewRegistry(0)
	r.MustCounter(metrics.Opts{Name: "example_requests_total", Help: "h", Labels: []string{"status_class"}})
	r.MustHistogram(metrics.Opts{Name: "example_seconds", Help: "h", Labels: []string{"step"}}, []float64{1})
	return r.Families()
}

func TestCheckDashboardSample(t *testing.T) {
	s, problems, err := CheckDashboard([]byte(sampleDashboard), dashboardFixture(t), DashboardOptions{Job: "example", Exposition: []byte(sampleExposition)})
	if err != nil || len(problems) != 0 {
		t.Fatalf("err %v problems %v", err, problems)
	}
	if s.Panels != 2 || !s.Families["example_requests_total"] || !s.Families["example_seconds"] || len(s.Families) != 2 {
		t.Fatalf("summary %+v", s)
	}
}

// Every mutation of the sample must be caught, each by its own problem.
func TestCheckDashboardRefusals(t *testing.T) {
	ds := `{"type": "prometheus", "uid": "${datasource}"}`
	cases := []struct {
		name, from, to, want string
	}{
		{"unknown metric", `rate(example_requests_total{job`, `rate(example_request_total{job`, "metric example_request_total is not exported"},
		{"unknown label", `{job=\"example\", instance=~\"$instance\"}[$__rate_interval]))", "legendFormat": "{{status_class}}"`, `{job=\"example\", route=\"x\"}[$__rate_interval]))", "legendFormat": "{{status_class}}"`, "has no label route"},
		{"label value drift", `{job=\"example\", instance=~\"$instance\"}[$__rate_interval]))", "legendFormat": "{{status_class}}"`, `{job=\"example\", status_class=\"500\"}[$__rate_interval]))", "legendFormat": "{{status_class}}"`, "label value drift"},
		{"grouping label", `sum by (status_class)`, `sum by (route_class)`, "grouping label route_class"},
		{"legend label", `"legendFormat": "{{status_class}}"`, `"legendFormat": "{{route_class}}"`, "legend uses {{route_class}}"},
		{"hard-coded datasource uid", `"type": "stat", "title": "Up", "datasource": ` + ds, `"type": "stat", "title": "Up", "datasource": {"type": "prometheus", "uid": "P1809F7CD0C75ACF3"}`, "datasource must be"},
		{"datasource by name", `"type": "stat", "title": "Up", "datasource": ` + ds, `"type": "stat", "title": "Up", "datasource": "Prometheus"`, "datasource must be"},
		{"missing panel datasource", `"type": "stat", "title": "Up", "datasource": ` + ds + `,`, `"type": "stat", "title": "Up",`, "missing datasource"},
		{"hard-coded URL", `"title": "Example"`, `"title": "Example", "description": "see https://grafana.example.com/d/x"`, "hard-coded URL"},
		{"link", `"title": "Example"`, `"title": "Example", "links": []`, `key "links" is not allowed`},
		{"export placeholder", `"title": "Example"`, `"title": "Example", "__inputs": []`, `key "__inputs" is not allowed`},
		{"undefined variable", `instance=~\"${instance}\"`, `instance=~\"${node}\"`, "$node is not a query variable"},
		{"variable outside a string", `[$__rate_interval]`, `[$instance]`, "may appear only as a range"},
		{"unpinned job", `rate(example_requests_total{job=\"example\", instance`, `rate(example_requests_total{instance`, `must pin job="example"`},
		{"other job", `rate(example_requests_total{job=\"example\", instance`, `rate(example_requests_total{job=\"other\", instance`, `must pin job="example"`},
		{"unknown function", `histogram_quantile(0.95`, `histogram_quantil(0.95`, "unknown function"},
		{"bad variable query", `label_values(example_requests_total{job=\"example\"}, instance)`, `query_result(example_requests_total)`, "must be label_values"},
		{"variable label", `label_values(example_requests_total{job=\"example\"}, instance)`, `label_values(example_requests_total{job=\"example\"}, route_class)`, "label_values label route_class"},
		{"duplicate panel id", `{"id": 3,`, `{"id": 2,`, "panel id must be positive and unique"},
		{"duplicate refId", `{"refId": "B"`, `{"refId": "A"`, "refId must be one unique capital letter"},
		{"panel type", `"type": "stat"`, `"type": "graph"`, `unsupported panel type "graph"`},
		{"empty query", `"expr": "up{job=\"example\", instance=~\"$instance\"}"`, `"expr": ""`, "empty query"},
		{"uid", `"agents-cloud-example"`, `"Example-1"`, "uid must match"},
		{"no datasource variable", `{"name": "datasource", "type": "datasource", "query": "prometheus"},`, ``, "needs exactly one datasource variable"},
		{"up with extra label", `up{job=\"example\", instance=~\"$instance\"}`, `up{job=\"example\", status_class=\"2xx\"}`, "up has no label status_class"},
	}
	for _, tc := range cases {
		if !strings.Contains(sampleDashboard, tc.from) {
			t.Fatalf("%s: sample does not contain %q", tc.name, tc.from)
		}
		doc := strings.Replace(sampleDashboard, tc.from, tc.to, 1)
		_, problems, err := CheckDashboard([]byte(doc), dashboardFixture(t), DashboardOptions{Job: "example", Exposition: []byte(sampleExposition)})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		found := false
		for _, p := range problems {
			found = found || strings.Contains(p, tc.want)
		}
		if !found {
			t.Errorf("%s: want a problem containing %q, got %v", tc.name, tc.want, problems)
		}
	}
	// A dashboard without a job selects none: a job matcher is refused.
	_, problems, err := CheckDashboard([]byte(sampleDashboard), dashboardFixture(t), DashboardOptions{})
	if err != nil || !strings.Contains(strings.Join(problems, "\n"), "this dashboard selects no job") {
		t.Fatalf("jobless dashboard: %v %v", err, problems)
	}
	for _, bad := range []string{`[]`, sampleDashboard + `{}`, `{"title": 1}`, `{`} {
		if _, _, err := CheckDashboard([]byte(bad), dashboardFixture(t), DashboardOptions{}); err == nil {
			t.Errorf("accepted %q", bad[:1])
		}
	}
}
