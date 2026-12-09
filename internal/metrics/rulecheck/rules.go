package rulecheck

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/metrics"
)

// Rule is one alerting rule from a rule file.
type Rule struct {
	File        string
	Group       string
	Line        int
	Alert       string
	Expr        string
	For         string
	Labels      map[string]string
	Annotations map[string]string
}

var (
	groupKeys = map[string]bool{"name": true, "interval": true, "rules": true}
	ruleKeys  = map[string]bool{"alert": true, "expr": true, "for": true, "keep_firing_for": true, "labels": true, "annotations": true}
)

// ParseFile reads one rule file.
func ParseFile(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rules, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i := range rules {
		rules[i].File = path
	}
	return rules, nil
}

// Parse reads rule-file text. It accepts alerting rules only: a recording
// rule, an unknown key or a non-string value is an error.
func Parse(data []byte) ([]Rule, error) {
	root, err := parseYAML(data)
	if err != nil {
		return nil, err
	}
	if root.mapping == nil || len(root.keys) != 1 || root.keys[0] != "groups" {
		return nil, fmt.Errorf("the document must hold exactly one key, groups")
	}
	groups := root.mapping["groups"]
	if groups.seq == nil {
		return nil, fmt.Errorf("line %d: groups must be a sequence", groups.line)
	}
	var out []Rule
	names := map[string]bool{}
	for _, g := range groups.seq {
		if err := onlyKeys(g, groupKeys); err != nil {
			return nil, err
		}
		name, err := str(g, "name", true)
		if err != nil {
			return nil, err
		}
		if names[name] {
			return nil, fmt.Errorf("line %d: duplicate group %q", g.line, name)
		}
		names[name] = true
		if _, err = str(g, "interval", false); err != nil {
			return nil, err
		}
		rules := g.mapping["rules"]
		if rules == nil || rules.seq == nil {
			return nil, fmt.Errorf("line %d: group %q needs a rules sequence", g.line, name)
		}
		for _, r := range rules.seq {
			if err := onlyKeys(r, ruleKeys); err != nil {
				return nil, err
			}
			rule := Rule{Group: name, Line: r.line}
			if rule.Alert, err = str(r, "alert", true); err != nil {
				return nil, err
			}
			if rule.Expr, err = str(r, "expr", true); err != nil {
				return nil, err
			}
			if rule.For, err = str(r, "for", false); err != nil {
				return nil, err
			}
			if _, err = str(r, "keep_firing_for", false); err != nil {
				return nil, err
			}
			if rule.Labels, err = strMap(r, "labels"); err != nil {
				return nil, err
			}
			if rule.Annotations, err = strMap(r, "annotations"); err != nil {
				return nil, err
			}
			out = append(out, rule)
		}
	}
	return out, nil
}

func onlyKeys(n *node, allowed map[string]bool) error {
	if n.mapping == nil {
		return fmt.Errorf("line %d: expected a mapping", n.line)
	}
	for _, k := range n.keys {
		if !allowed[k] {
			return fmt.Errorf("line %d: unsupported key %q", n.mapping[k].line, k)
		}
	}
	return nil
}

func str(n *node, key string, required bool) (string, error) {
	v := n.mapping[key]
	if v == nil {
		if required {
			return "", fmt.Errorf("line %d: missing %q", n.line, key)
		}
		return "", nil
	}
	if v.scalar == nil || strings.TrimSpace(*v.scalar) == "" {
		return "", fmt.Errorf("line %d: %q must be a non-empty string", v.line, key)
	}
	return *v.scalar, nil
}

func strMap(n *node, key string) (map[string]string, error) {
	v := n.mapping[key]
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	if v.mapping == nil {
		return nil, fmt.Errorf("line %d: %q must be a mapping", v.line, key)
	}
	for _, k := range v.keys {
		s, err := str(v, k, true)
		if err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, nil
}

// Options configures Check.
type Options struct {
	// Component is the value every rule's component label must carry.
	Component string
	// Job is the scrape job name a selector on a metric shared by several
	// components (process, build and registry families) must pin, and the
	// only job an up selector may name.
	Job string
	// Shared lists metric families every component registers; a selector on
	// one must carry job="<Job>" so it cannot match another component.
	Shared map[string]bool
	// RepoRoot resolves runbook_url paths.
	RepoRoot string
	// Exposition, when set, is the component's /metrics text after the
	// caller exercised it. Every counter or histogram selector must then
	// match an exposed series: a counter series created only at its first
	// event is first scraped at 1, so increase() and rate() never see that
	// event. A gauge selector must match an exposed series whenever its
	// family exposes any, which catches label values that drifted.
	Exposition []byte
}

var (
	alertName   = regexp.MustCompile(`^AgentsCloud[A-Z][A-Za-z0-9]*$`)
	duration    = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)
	runbookLink = regexp.MustCompile(`^docs/runbooks/[a-z0-9-]+\.md#[a-z0-9-]+$`)
	severities  = map[string]bool{"critical": true, "warning": true}
	// targetLabels are attached by the scrape, not by the registry.
	targetLabels = map[string]bool{"job": true, "instance": true}
)

// series maps every exposed series name to its label names.
func series(families []metrics.FamilyInfo) map[string]map[string]bool {
	out, _ := seriesKinds(families)
	return out
}

// seriesKinds is series plus the family kind of every series name.
func seriesKinds(families []metrics.FamilyInfo) (map[string]map[string]bool, map[string]string) {
	out := map[string]map[string]bool{}
	kinds := map[string]string{}
	add := func(name, kind string, labels []string, extra ...string) {
		set := map[string]bool{}
		for _, l := range append(append([]string(nil), labels...), extra...) {
			set[l] = true
		}
		out[name] = set
		kinds[name] = kind
	}
	for _, f := range families {
		if f.Kind == "histogram" {
			add(f.Name+"_bucket", f.Kind, f.Labels, "le")
			add(f.Name+"_sum", f.Kind, f.Labels)
			add(f.Name+"_count", f.Kind, f.Labels)
			continue
		}
		add(f.Name, f.Kind, f.Labels)
	}
	return out, kinds
}

var templateLabel = regexp.MustCompile(`\$labels\.([A-Za-z_][A-Za-z0-9_]*)`)

// Check validates rules against the families one component registers and
// returns every problem found, sorted.
func Check(rules []Rule, families []metrics.FamilyInfo, o Options) []string {
	known, kinds := seriesKinds(families)
	var problems []string
	var exposed map[string][]map[string]string
	if o.Exposition != nil {
		var err error
		if exposed, err = ParseExposition(o.Exposition); err != nil {
			return []string{fmt.Sprintf("exposition: %v", err)}
		}
	}
	add := func(r Rule, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("%s:%d %s: %s", filepath.Base(r.File), r.Line, r.Alert, fmt.Sprintf(format, args...)))
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if !alertName.MatchString(r.Alert) {
			add(r, "alert name must match %s", alertName)
		}
		if seen[r.Alert] {
			add(r, "duplicate alert name")
		}
		seen[r.Alert] = true
		if r.For == "" || !duration.MatchString(r.For) {
			add(r, "for must be a duration such as 5m, got %q", r.For)
		}
		if !severities[r.Labels["severity"]] {
			add(r, "severity label must be critical or warning, got %q", r.Labels["severity"])
		}
		if r.Labels["component"] != o.Component {
			add(r, "component label must be %q, got %q", o.Component, r.Labels["component"])
		}
		for _, a := range []string{"summary", "description", "runbook_url"} {
			if strings.TrimSpace(r.Annotations[a]) == "" {
				add(r, "missing annotation %s", a)
			}
		}
		if p := checkRunbook(r, o.RepoRoot); p != "" {
			add(r, "%s", p)
		}
		expr, err := Analyze(r.Expr)
		if err != nil {
			add(r, "expr: %v", err)
			continue
		}
		selectors := expr.Selectors
		if len(selectors) == 0 {
			add(r, "expr references no metric")
		}
		// Labels a grouping clause or an annotation may name: the target
		// labels and the labels of every selected metric.
		usable := map[string]bool{"job": true, "instance": true}
		for _, s := range selectors {
			if j, ok := s.Matchers["job"]; ok && (j != o.Job || s.Ops["job"] != "=") {
				add(r, "%s: a job matcher must be job=%q", s.Metric, o.Job)
			}
			if s.Metric == "up" {
				if s.Matchers["job"] != o.Job || len(s.Matchers) != 1 {
					add(r, "up must select exactly job=%q", o.Job)
				}
				continue
			}
			labels, ok := known[s.Metric]
			if !ok {
				add(r, "metric %s is not registered by %s", s.Metric, o.Component)
				continue
			}
			for l := range labels {
				usable[l] = true
			}
			for l := range s.Matchers {
				if !labels[l] && !targetLabels[l] {
					add(r, "metric %s has no label %s", s.Metric, l)
				}
			}
			if o.Shared[s.Metric] && s.Matchers["job"] != o.Job {
				add(r, "metric %s is exported by every component; select job=%q", s.Metric, o.Job)
			}
			if exposed == nil {
				continue
			}
			have := exposed[s.Metric]
			matched, merr := anyMatch(s, have)
			switch {
			case merr != nil:
				add(r, "%s: %v", s.Metric, merr)
			case matched:
			case kinds[s.Metric] == "counter" || kinds[s.Metric] == "histogram":
				add(r, "no exposed %s series matches %s; export it at 0 before its first event, or the first increase is never seen", s.Metric, describe(s))
			case len(have) > 0:
				add(r, "no exposed %s series matches %s (label value drift?)", s.Metric, describe(s))
			}
		}
		for _, l := range expr.Grouping {
			if !usable[l] {
				add(r, "grouping label %s is not a label of any selected metric", l)
			}
		}
		for _, k := range sortedKeys(r.Annotations) {
			for _, m := range templateLabel.FindAllStringSubmatch(r.Annotations[k], -1) {
				if !usable[m[1]] {
					add(r, "annotation %s uses $labels.%s, which no selected metric has", k, m[1])
				}
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// checkRunbook verifies that runbook_url names an existing section of a
// repository runbook and that the section mentions the alert by name.
func checkRunbook(r Rule, root string) string {
	link := r.Annotations["runbook_url"]
	if !runbookLink.MatchString(link) {
		return fmt.Sprintf("runbook_url must be docs/runbooks/<file>.md#<anchor>, got %q", link)
	}
	file, anchor, _ := strings.Cut(link, "#")
	// fs.ReadFile on os.DirFS: the runbook path (already restricted by
	// runbookLink) is resolved inside root without building a host path, and
	// fs.ValidPath refuses any ".." element.
	data, err := fs.ReadFile(os.DirFS(root), file)
	if err != nil {
		return fmt.Sprintf("runbook %s is not readable", file)
	}
	section, ok := Section(string(data), anchor)
	if !ok {
		return fmt.Sprintf("runbook %s has no heading with anchor #%s", file, anchor)
	}
	if !strings.Contains(section, r.Alert) {
		return fmt.Sprintf("runbook section %s does not name the alert", link)
	}
	return ""
}

var headingLine = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*\s*$`)

// Slug computes the GitHub heading anchor of a Markdown heading text.
func Slug(heading string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(heading) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteRune(c)
		case c == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// Section returns the Markdown text from the heading whose anchor is anchor
// up to the next heading of the same or a higher level. Duplicate headings
// get GitHub's -1, -2 … suffixes. Fenced code blocks are not headings.
func Section(doc, anchor string) (string, bool) {
	lines := strings.Split(doc, "\n")
	counts := map[string]int{}
	fenced := false
	start, level := -1, 0
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fenced = !fenced
			continue
		}
		m := headingLine.FindStringSubmatch(l)
		if fenced || m == nil {
			continue
		}
		if start >= 0 && len(m[1]) <= level {
			return strings.Join(lines[start:i], "\n"), true
		}
		slug := Slug(strings.ReplaceAll(m[2], "`", ""))
		if n := counts[slug]; n > 0 {
			counts[slug] = n + 1
			slug = fmt.Sprintf("%s-%d", slug, n)
		} else {
			counts[slug] = 1
		}
		if start < 0 && slug == anchor {
			start, level = i, len(m[1])
		}
	}
	if start >= 0 {
		return strings.Join(lines[start:], "\n"), true
	}
	return "", false
}

// SharedSeries returns the series names every agents-cloud component exports
// under prefix: the registry's own families, build info and the process and
// Go runtime families. Selectors on them must pin the component's job.
func SharedSeries(prefix string) (map[string]bool, error) {
	r := metrics.NewRegistry(0)
	if err := metrics.RegisterBuildInfo(r, prefix, "shared"); err != nil {
		return nil, err
	}
	if err := metrics.RegisterProcessMetrics(r, prefix); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for name := range series(r.Families()) {
		out[name] = true
	}
	return out, nil
}

// CheckFile parses one rule file and checks it; it returns the rule count.
func CheckFile(path string, families []metrics.FamilyInfo, o Options) (int, []string, error) {
	rules, err := ParseFile(path)
	if err != nil {
		return 0, nil, err
	}
	if o.Shared == nil {
		if o.Shared, err = SharedSeries("agents_cloud"); err != nil {
			return 0, nil, err
		}
	}
	return len(rules), Check(rules, families, o), nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func describe(s Selector) string {
	parts := make([]string, 0, len(s.Matchers))
	for _, l := range sortedKeys(s.Matchers) {
		parts = append(parts, fmt.Sprintf("%s%s%q", l, s.Ops[l], s.Matchers[l]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// anyMatch reports whether one of the exposed label sets satisfies every
// matcher of s other than the scrape target labels. A missing label matches
// as the empty string, as in PromQL.
func anyMatch(s Selector, have []map[string]string) (bool, error) {
	type test func(string) bool
	var tests []struct {
		label string
		ok    test
	}
	for _, l := range sortedKeys(s.Matchers) {
		if targetLabels[l] {
			continue
		}
		v, op := s.Matchers[l], s.Ops[l]
		var ok test
		switch op {
		case "=":
			ok = func(x string) bool { return x == v }
		case "!=":
			ok = func(x string) bool { return x != v }
		case "=~", "!~":
			re, err := regexp.Compile("^(?:" + v + ")$")
			if err != nil {
				return false, fmt.Errorf("matcher %s%s%q: %v", l, op, v, err)
			}
			want := op == "=~"
			ok = func(x string) bool { return re.MatchString(x) == want }
		default:
			return false, fmt.Errorf("matcher %s has no operator", l)
		}
		tests = append(tests, struct {
			label string
			ok    test
		}{l, ok})
	}
	for _, labels := range have {
		all := true
		for _, t := range tests {
			if !t.ok(labels[t.label]) {
				all = false
				break
			}
		}
		if all {
			return true, nil
		}
	}
	return false, nil
}

// ParseExposition reads Prometheus text exposition into series name →
// label sets. It accepts what metrics.Registry writes.
func ParseExposition(data []byte) (map[string][]map[string]string, error) {
	out := map[string][]map[string]string{}
	for no, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := 0
		for i < len(line) && identPart(line[i]) {
			i++
		}
		if i == 0 {
			return nil, fmt.Errorf("line %d: expected a metric name", no+1)
		}
		name := line[:i]
		labels := map[string]string{}
		if i < len(line) && line[i] == '{' {
			i++
			for {
				if i < len(line) && line[i] == '}' {
					i++
					break
				}
				j := i
				for j < len(line) && identPart(line[j]) {
					j++
				}
				if j == i || j+1 >= len(line) || line[j] != '=' || line[j+1] != '"' {
					return nil, fmt.Errorf("line %d: malformed labels", no+1)
				}
				key := line[i:j]
				var b strings.Builder
				k := j + 2
				for ; k < len(line) && line[k] != '"'; k++ {
					if line[k] == '\\' && k+1 < len(line) {
						k++
						switch line[k] {
						case 'n':
							b.WriteByte('\n')
						default:
							b.WriteByte(line[k])
						}
						continue
					}
					b.WriteByte(line[k])
				}
				if k >= len(line) {
					return nil, fmt.Errorf("line %d: unterminated label value", no+1)
				}
				labels[key] = b.String()
				i = k + 1
				if i < len(line) && line[i] == ',' {
					i++
				}
			}
		}
		if i >= len(line) || line[i] != ' ' {
			return nil, fmt.Errorf("line %d: expected a value", no+1)
		}
		out[name] = append(out[name], labels)
	}
	return out, nil
}
