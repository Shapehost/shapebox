package rulecheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ccycv/agents-cloud/internal/metrics"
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
	out := map[string]map[string]bool{}
	add := func(name string, labels []string, extra ...string) {
		set := map[string]bool{}
		for _, l := range append(append([]string(nil), labels...), extra...) {
			set[l] = true
		}
		out[name] = set
	}
	for _, f := range families {
		if f.Kind == "histogram" {
			add(f.Name+"_bucket", f.Labels, "le")
			add(f.Name+"_sum", f.Labels)
			add(f.Name+"_count", f.Labels)
			continue
		}
		add(f.Name, f.Labels)
	}
	return out
}

// Check validates rules against the families one component registers and
// returns every problem found, sorted.
func Check(rules []Rule, families []metrics.FamilyInfo, o Options) []string {
	known := series(families)
	var problems []string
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
		selectors, err := Selectors(r.Expr)
		if err != nil {
			add(r, "expr: %v", err)
			continue
		}
		if len(selectors) == 0 {
			add(r, "expr references no metric")
		}
		for _, s := range selectors {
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
			for l := range s.Matchers {
				if !labels[l] && !targetLabels[l] {
					add(r, "metric %s has no label %s", s.Metric, l)
				}
			}
			if o.Shared[s.Metric] && s.Matchers["job"] != o.Job {
				add(r, "metric %s is exported by every component; select job=%q", s.Metric, o.Job)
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
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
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
