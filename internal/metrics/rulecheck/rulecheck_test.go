package rulecheck

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/metrics"
)

const sample = `# leading comment
groups:
  - name: example
    rules:
      - alert: AgentsCloudExampleHigh
        expr: |
          sum by (job, instance) (rate(example_requests_total{status_class="5xx"}[5m]))
            / sum by (job, instance) (rate(example_requests_total[5m])) > 0.05
        for: 10m
        labels:
          severity: warning
          component: example
        annotations:
          summary: "Example \"quoted\" summary"
          description: 'It''s high: {{ $value }}'
          runbook_url: docs/runbooks/alerts.md#example-high

      - alert: AgentsCloudExampleDown
        expr: up{job="example"} == 0
        for: 2m
        labels:
          severity: critical
          component: example
        annotations:
          summary: down
          description: >-
            folded
            text
          runbook_url: docs/runbooks/alerts.md#example-down
`

const sampleRunbook = "# Alerts\n\n## Example high\n\n`AgentsCloudExampleHigh` fires.\n\n## Example down\n\nAgentsCloudExampleDown.\n"

func fixture(t *testing.T) (string, []metrics.FamilyInfo) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "docs", "runbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "runbooks", "alerts.md"), []byte(sampleRunbook), 0o644); err != nil {
		t.Fatal(err)
	}
	r := metrics.NewRegistry(0)
	r.MustCounter(metrics.Opts{Name: "example_requests_total", Help: "h", Labels: []string{"status_class"}})
	r.MustHistogram(metrics.Opts{Name: "example_seconds", Help: "h", Labels: []string{"step"}}, []float64{1})
	return root, r.Families()
}

func TestParseAndCheckSample(t *testing.T) {
	rules, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].Alert != "AgentsCloudExampleHigh" || rules[1].For != "2m" {
		t.Fatalf("rules %+v", rules)
	}
	if !strings.Contains(rules[0].Expr, "\n  / sum") || rules[0].Annotations["summary"] != `Example "quoted" summary` || rules[0].Annotations["description"] != "It's high: {{ $value }}" || rules[1].Annotations["description"] != "folded text" {
		t.Fatalf("scalars %q %+v %+v", rules[0].Expr, rules[0].Annotations, rules[1].Annotations)
	}
	root, families := fixture(t)
	if p := Check(rules, families, Options{Component: "example", Job: "example", RepoRoot: root}); len(p) != 0 {
		t.Fatalf("unexpected problems: %v", p)
	}
}

func TestSelectors(t *testing.T) {
	got, err := Selectors(`histogram_quantile(0.99, sum by (le) (rate(a_seconds_bucket{step="x", le!~"1"}[5m]))) > on(job) group_left b offset 1h and c{x='y'} unless absent(d)`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Selector{{"a_seconds_bucket", map[string]string{"step": "x", "le": "1"}}, {"b", map[string]string{}}, {"c", map[string]string{"x": "y"}}, {"d", map[string]string{}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	// A metric named like an aggregation is still a metric.
	if got, err := Selectors(`sum > 0 and count_total`); err != nil || len(got) != 2 || got[0].Metric != "sum" {
		t.Fatalf("bare aggregation name: %+v %v", got, err)
	}
	for _, bad := range []string{`{job="x"}`, `rat(x[5m])`, `x{a=b}`, `x{a="b"`, `x[5m`, `x{a="b",a="c"}`, `"unterminated`, `x # c`} {
		if _, err := Selectors(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestCheckFindsDrift(t *testing.T) {
	root, families := fixture(t)
	base := Rule{File: "x.yml", Alert: "AgentsCloudExampleHigh", Expr: `example_requests_total > 0`, For: "5m",
		Labels:      map[string]string{"severity": "warning", "component": "example"},
		Annotations: map[string]string{"summary": "s", "description": "d", "runbook_url": "docs/runbooks/alerts.md#example-high"}}
	opts := Options{Component: "example", Job: "example", RepoRoot: root, Shared: map[string]bool{"example_seconds_count": true}}
	if p := Check([]Rule{base}, families, opts); len(p) != 0 {
		t.Fatalf("base rule: %v", p)
	}
	mutate := func(f func(*Rule)) Rule {
		r := base
		r.Labels = map[string]string{"severity": "warning", "component": "example"}
		r.Annotations = map[string]string{"summary": "s", "description": "d", "runbook_url": "docs/runbooks/alerts.md#example-high"}
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		rule Rule
		want string
	}{
		"unregistered metric":   {mutate(func(r *Rule) { r.Expr = `example_request_total > 0` }), "not registered"},
		"histogram base name":   {mutate(func(r *Rule) { r.Expr = `example_seconds > 0` }), "not registered"},
		"unknown label":         {mutate(func(r *Rule) { r.Expr = `example_requests_total{status="5xx"} > 0` }), "no label status"},
		"le only on buckets":    {mutate(func(r *Rule) { r.Expr = `example_seconds_count{le="1"} > 0` }), "no label le"},
		"shared without job":    {mutate(func(r *Rule) { r.Expr = `example_seconds_count > 0` }), "select job"},
		"up other job":          {mutate(func(r *Rule) { r.Expr = `up{job="other"} == 0` }), "up must select"},
		"no metric":             {mutate(func(r *Rule) { r.Expr = `vector(1) > 0` }), "no metric"},
		"bad severity":          {mutate(func(r *Rule) { r.Labels["severity"] = "page" }), "severity"},
		"wrong component":       {mutate(func(r *Rule) { r.Labels["component"] = "node" }), "component"},
		"missing for":           {mutate(func(r *Rule) { r.For = "" }), "for must be"},
		"missing description":   {mutate(func(r *Rule) { delete(r.Annotations, "description") }), "description"},
		"bad name":              {mutate(func(r *Rule) { r.Alert = "ExampleHigh" }), "alert name"},
		"missing anchor":        {mutate(func(r *Rule) { r.Annotations["runbook_url"] = "docs/runbooks/alerts.md#nope" }), "no heading"},
		"missing runbook":       {mutate(func(r *Rule) { r.Annotations["runbook_url"] = "docs/runbooks/none.md#example-high" }), "not readable"},
		"section without alert": {mutate(func(r *Rule) { r.Annotations["runbook_url"] = "docs/runbooks/alerts.md#example-down" }), "does not name"},
		"external runbook":      {mutate(func(r *Rule) { r.Annotations["runbook_url"] = "https://example.com/x" }), "runbook_url must"},
	} {
		p := Check([]Rule{tc.rule}, families, opts)
		if len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), tc.want) {
			t.Errorf("%s: problems %v, want %q", name, p, tc.want)
		}
	}
	if p := Check([]Rule{base, base}, families, opts); len(p) != 1 || !strings.Contains(p[0], "duplicate") {
		t.Fatalf("duplicate: %v", p)
	}
}

func TestParseRefusesUnsupportedYAML(t *testing.T) {
	for name, doc := range map[string]string{
		"recording rule":   "groups:\n  - name: g\n    rules:\n      - record: x\n        expr: y\n",
		"unknown key":      "groups:\n  - name: g\n    extra: 1\n    rules:\n      - alert: A\n        expr: y\n",
		"second root key":  "groups:\n  - name: g\n    rules:\n      - alert: A\n        expr: y\nother: z\n",
		"duplicate key":    "groups:\n  - name: g\n    name: h\n    rules:\n      - alert: A\n        expr: y\n",
		"flow sequence":    "groups: [a]\n",
		"anchor":           "groups:\n  - name: &a g\n    rules:\n      - alert: A\n        expr: y\n",
		"trailing comment": "groups:\n  - name: g # c\n    rules:\n      - alert: A\n        expr: y\n",
		"tab":              "groups:\n\t- name: g\n",
		"labels not map":   "groups:\n  - name: g\n    rules:\n      - alert: A\n        expr: y\n        labels: x\n",
		"duplicate group":  "groups:\n  - name: g\n    rules:\n      - alert: A\n        expr: y\n  - name: g\n    rules:\n      - alert: B\n        expr: y\n",
		"bad indentation":  "groups:\n  - name: g\n      rules:\n",
		"block comment":    "groups:\n  - name: g\n    rules:\n      - alert: A\n        expr: |\n          x\n          # y\n",
		"document marker":  "---\ngroups:\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSectionAnchors(t *testing.T) {
	doc := "# T\n\n## `A` thing (x)\n\nbody a\n\n### Sub\n\nsub\n\n## A thing x\n\nsecond\n\n```\n## not a heading\n```\n"
	if s, ok := Section(doc, "a-thing-x"); !ok || !strings.Contains(s, "body a") || !strings.Contains(s, "sub") || strings.Contains(s, "second") {
		t.Fatalf("first section %q %v", s, ok)
	}
	if s, ok := Section(doc, "a-thing-x-1"); !ok || !strings.Contains(s, "second") {
		t.Fatalf("duplicate suffix %q %v", s, ok)
	}
	if _, ok := Section(doc, "not-a-heading"); ok {
		t.Fatal("fenced heading counted")
	}
}
