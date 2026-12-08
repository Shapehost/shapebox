package rulecheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/metrics"
)

// DashboardOptions configures CheckDashboard.
type DashboardOptions struct {
	// Job, when set, is the scrape job every selector must pin with
	// job="<Job>", so a panel cannot mix components. When empty (the backup
	// textfile, scraped through any node_exporter job) a job matcher is an
	// error.
	Job string
	// Exposition, when set, is the component's /metrics text after the
	// caller exercised it. A selector whose family exposes series must match
	// one of them, which catches label values that drifted.
	Exposition []byte
}

// DashboardSummary reports what a dashboard references.
type DashboardSummary struct {
	Panels int
	// Families are the metric families (histograms by family name) the
	// panel and variable queries select.
	Families map[string]bool
}

// DatasourceVariable is the only data source reference a dashboard may use:
// every panel, target and query variable names the Prometheus data source
// chosen through the "datasource" template variable, never a fixed UID.
const DatasourceVariable = "${datasource}"

var (
	dashboardUID   = regexp.MustCompile(`^agents-cloud-[a-z0-9-]{1,26}$`)
	variableName   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	panelTypes     = map[string]bool{"timeseries": true, "stat": true, "table": true, "bargauge": true, "gauge": true}
	builtinRanges  = map[string]bool{"__rate_interval": true, "__interval": true, "__range": true}
	labelValuesRE  = regexp.MustCompile(`^label_values\((.+),\s*([a-zA-Z_][a-zA-Z0-9_]*)\)$`)
	legendLabel    = regexp.MustCompile(`\{\{\s*([^}]*?)\s*\}\}`)
	forbiddenKeys  = map[string]bool{"__inputs": true, "__requires": true, "__elements": true, "url": true, "links": true}
	refIDPattern   = regexp.MustCompile(`^[A-Z]$`)
	allowedVarType = map[string]bool{"datasource": true, "query": true}
)

type dashboardJSON struct {
	Title      string          `json:"title"`
	UID        string          `json:"uid"`
	Panels     []dashboardItem `json:"panels"`
	Templating struct {
		List []dashboardVariable `json:"list"`
	} `json:"templating"`
}

type dashboardItem struct {
	ID         int               `json:"id"`
	Type       string            `json:"type"`
	Title      string            `json:"title"`
	Datasource json.RawMessage   `json:"datasource"`
	Targets    []dashboardTarget `json:"targets"`
	Panels     []dashboardItem   `json:"panels"`
}

type dashboardTarget struct {
	RefID        string          `json:"refId"`
	Expr         string          `json:"expr"`
	LegendFormat string          `json:"legendFormat"`
	Datasource   json.RawMessage `json:"datasource"`
}

type dashboardVariable struct {
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Query      json.RawMessage `json:"query"`
	Datasource json.RawMessage `json:"datasource"`
}

// CheckDashboardFile reads one Grafana dashboard and checks it.
func CheckDashboardFile(path string, families []metrics.FamilyInfo, o DashboardOptions) (DashboardSummary, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DashboardSummary{}, nil, err
	}
	s, problems, err := CheckDashboard(data, families, o)
	if err != nil {
		return s, nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return s, problems, nil
}

// CheckDashboard validates a Grafana dashboard against the families one
// component registers. It returns an error when the document is not one
// JSON object, and otherwise every problem found, sorted: a query naming a
// metric or label the component does not export, a label value no exposed
// series has, a grouping or legend label no selected metric has, a
// hard-coded data source, URL or link, an undefined template variable, or a
// malformed panel.
func CheckDashboard(data []byte, families []metrics.FamilyInfo, o DashboardOptions) (DashboardSummary, []string, error) {
	var raw any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return DashboardSummary{}, nil, err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return DashboardSummary{}, nil, errors.New("trailing data after the dashboard")
	}
	if _, ok := raw.(map[string]any); !ok {
		return DashboardSummary{}, nil, errors.New("the dashboard must be a JSON object")
	}
	var d dashboardJSON
	if err := json.Unmarshal(data, &d); err != nil {
		return DashboardSummary{}, nil, err
	}
	c := dashboardChecker{o: o, summary: DashboardSummary{Families: map[string]bool{}}, vars: map[string]bool{}}
	c.known, c.kinds = seriesKinds(families)
	c.family = map[string]string{}
	for _, f := range families {
		c.family[f.Name] = f.Name
		if f.Kind == "histogram" {
			for _, s := range []string{"_bucket", "_sum", "_count"} {
				c.family[f.Name+s] = f.Name
			}
		}
	}
	if o.Exposition != nil {
		var err error
		if c.exposed, err = ParseExposition(o.Exposition); err != nil {
			return DashboardSummary{}, nil, fmt.Errorf("exposition: %v", err)
		}
	}
	c.walk("$", raw)
	if strings.TrimSpace(d.Title) == "" {
		c.add("dashboard", "missing title")
	}
	if !dashboardUID.MatchString(d.UID) {
		c.add("dashboard", "uid must match %s, got %q", dashboardUID, d.UID)
	}
	c.variables(d.Templating.List)
	ids := map[int]bool{}
	var panels func(items []dashboardItem, inRow bool)
	panels = func(items []dashboardItem, inRow bool) {
		for _, p := range items {
			where := fmt.Sprintf("panel %d %q", p.ID, p.Title)
			if p.ID <= 0 || ids[p.ID] {
				c.add(where, "panel id must be positive and unique")
			}
			ids[p.ID] = true
			if strings.TrimSpace(p.Title) == "" {
				c.add(where, "missing title")
			}
			if p.Type == "row" {
				if inRow {
					c.add(where, "rows cannot nest")
				}
				if len(p.Targets) != 0 {
					c.add(where, "a row has no queries")
				}
				panels(p.Panels, true)
				continue
			}
			if !panelTypes[p.Type] {
				c.add(where, "unsupported panel type %q", p.Type)
			}
			if len(p.Panels) != 0 {
				c.add(where, "only rows hold panels")
			}
			if len(p.Datasource) == 0 {
				c.add(where, "missing datasource %s", DatasourceVariable)
			}
			if len(p.Targets) == 0 {
				c.add(where, "panel has no queries")
			}
			c.summary.Panels++
			refs := map[string]bool{}
			for _, t := range p.Targets {
				tw := where + " target " + t.RefID
				if !refIDPattern.MatchString(t.RefID) || refs[t.RefID] {
					c.add(tw, "refId must be one unique capital letter")
				}
				refs[t.RefID] = true
				usable := c.expr(tw, t.Expr)
				for _, m := range legendLabel.FindAllStringSubmatch(t.LegendFormat, -1) {
					if usable != nil && !usable[m[1]] {
						c.add(tw, "legend uses {{%s}}, which no selected metric has", m[1])
					}
				}
			}
		}
	}
	panels(d.Panels, false)
	if c.summary.Panels == 0 {
		c.add("dashboard", "no panels")
	}
	sort.Strings(c.problems)
	return c.summary, c.problems, nil
}

type dashboardChecker struct {
	o        DashboardOptions
	known    map[string]map[string]bool
	kinds    map[string]string
	family   map[string]string
	exposed  map[string][]map[string]string
	vars     map[string]bool
	summary  DashboardSummary
	problems []string
}

func (c *dashboardChecker) add(where, format string, args ...any) {
	c.problems = append(c.problems, where+": "+fmt.Sprintf(format, args...))
}

// walk refuses export placeholders, links and URLs anywhere, and any data
// source reference other than the datasource variable.
func (c *dashboardChecker) walk(path string, v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedAnyKeys(x) {
			p := path + "." + k
			if forbiddenKeys[k] {
				c.add(p, "key %q is not allowed (no export placeholders, links or URLs)", k)
				continue
			}
			if k == "datasource" {
				ds, ok := x[k].(map[string]any)
				if !ok || len(ds) != 2 || ds["type"] != "prometheus" || ds["uid"] != DatasourceVariable {
					c.add(p, "datasource must be {\"type\":\"prometheus\",\"uid\":%q}", DatasourceVariable)
				}
				continue
			}
			c.walk(p, x[k])
		}
	case []any:
		for i, e := range x {
			c.walk(fmt.Sprintf("%s[%d]", path, i), e)
		}
	case string:
		if strings.Contains(x, "://") {
			c.add(path, "hard-coded URL")
		}
	}
}

func (c *dashboardChecker) variables(list []dashboardVariable) {
	datasources := 0
	for _, v := range list {
		where := "variable " + v.Name
		if !variableName.MatchString(v.Name) || c.vars[v.Name] {
			c.add(where, "variable names must be unique lowercase identifiers")
		}
		c.vars[v.Name] = true
		if !allowedVarType[v.Type] {
			c.add(where, "unsupported variable type %q", v.Type)
			continue
		}
		if v.Type == "datasource" {
			datasources++
			var q string
			if v.Name != "datasource" || json.Unmarshal(v.Query, &q) != nil || q != "prometheus" || len(v.Datasource) != 0 {
				c.add(where, "the data source variable must be named datasource with query \"prometheus\"")
			}
		}
	}
	if datasources != 1 {
		c.add("dashboard", "needs exactly one datasource variable, got %d", datasources)
	}
	// Query variables are checked once every name is known.
	for _, v := range list {
		if v.Type != "query" {
			continue
		}
		where := "variable " + v.Name
		if len(v.Datasource) == 0 {
			c.add(where, "missing datasource %s", DatasourceVariable)
		}
		var q struct {
			Query string `json:"query"`
		}
		var s string
		if json.Unmarshal(v.Query, &s) == nil {
			q.Query = s
		} else if json.Unmarshal(v.Query, &q) != nil {
			c.add(where, "query must be a string or {\"query\": …}")
			continue
		}
		m := labelValuesRE.FindStringSubmatch(strings.TrimSpace(q.Query))
		if m == nil {
			c.add(where, "query must be label_values(<selector>, <label>), got %q", q.Query)
			continue
		}
		usable := c.expr(where, m[1])
		if usable != nil && !usable[m[2]] {
			c.add(where, "label_values label %s is not a label of the selected metric", m[2])
		}
	}
}

// substitute replaces the interval built-ins outside strings and checks
// that every other variable reference is a defined variable inside a quoted
// label value.
func (c *dashboardChecker) substitute(where, expr string) (string, bool) {
	var b strings.Builder
	var quote byte
	ok := true
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(expr) {
				b.WriteByte(ch)
				i++
				b.WriteByte(expr[i])
				continue
			}
			if ch == quote {
				quote = 0
			}
		} else if ch == '"' || ch == '\'' || ch == '`' {
			quote = ch
		}
		if ch != '$' {
			b.WriteByte(ch)
			continue
		}
		j := i + 1
		braced := j < len(expr) && expr[j] == '{'
		if braced {
			j++
		}
		k := j
		for k < len(expr) && (identPart(expr[k]) && expr[k] != ':') {
			k++
		}
		name := expr[j:k]
		if braced {
			if k >= len(expr) || expr[k] != '}' {
				c.add(where, "unterminated ${…} reference")
				return "", false
			}
			k++
		}
		switch {
		case name == "":
			c.add(where, "a bare $ is not allowed")
			ok = false
		case quote == 0 && builtinRanges[name]:
			b.WriteString("5m")
		case quote == 0:
			c.add(where, "$%s may appear only as a range ($__rate_interval, $__interval, $__range)", name)
			ok = false
		case !c.vars[name] || name == "datasource":
			c.add(where, "$%s is not a query variable of this dashboard", name)
			ok = false
		default:
			b.WriteString(expr[i:k])
		}
		i = k - 1
	}
	return b.String(), ok
}

// expr checks one query and returns the labels its legend and grouping may
// use, or nil when the expression could not be analyzed.
func (c *dashboardChecker) expr(where, expr string) map[string]bool {
	if strings.TrimSpace(expr) == "" {
		c.add(where, "empty query")
		return nil
	}
	sub, ok := c.substitute(where, expr)
	if !ok {
		return nil
	}
	e, err := Analyze(sub)
	if err != nil {
		c.add(where, "expr: %v", err)
		return nil
	}
	if len(e.Selectors) == 0 {
		c.add(where, "query references no metric")
	}
	usable := map[string]bool{"job": true, "instance": true}
	for _, s := range e.Selectors {
		c.selector(where, s, usable)
	}
	for _, l := range e.Grouping {
		if !usable[l] {
			c.add(where, "grouping label %s is not a label of any selected metric", l)
		}
	}
	return usable
}

func (c *dashboardChecker) selector(where string, s Selector, usable map[string]bool) {
	job, pinned := s.Matchers["job"]
	switch {
	case c.o.Job == "" && pinned:
		c.add(where, "%s: this dashboard selects no job", s.Metric)
	case c.o.Job != "" && (!pinned || job != c.o.Job || s.Ops["job"] != "="):
		c.add(where, "%s: every selector must pin job=%q", s.Metric, c.o.Job)
	}
	if s.Metric == "up" {
		if c.o.Job == "" {
			c.add(where, "up needs a pinned job")
		}
		for l := range s.Matchers {
			if !targetLabels[l] {
				c.add(where, "up has no label %s", l)
			}
		}
		return
	}
	labels, ok := c.known[s.Metric]
	if !ok {
		c.add(where, "metric %s is not exported by this component", s.Metric)
		return
	}
	c.summary.Families[c.family[s.Metric]] = true
	for l := range labels {
		usable[l] = true
	}
	literal := Selector{Metric: s.Metric, Matchers: map[string]string{}, Ops: map[string]string{}}
	for l, v := range s.Matchers {
		if !labels[l] && !targetLabels[l] {
			c.add(where, "metric %s has no label %s", s.Metric, l)
		}
		if !strings.Contains(v, "$") {
			literal.Matchers[l], literal.Ops[l] = v, s.Ops[l]
		}
	}
	if c.exposed == nil {
		return
	}
	have := c.exposed[s.Metric]
	matched, err := anyMatch(literal, have)
	switch {
	case err != nil:
		c.add(where, "%s: %v", s.Metric, err)
	case !matched && len(have) > 0:
		c.add(where, "no exposed %s series matches %s (label value drift?)", s.Metric, describe(literal))
	}
}

func sortedAnyKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
