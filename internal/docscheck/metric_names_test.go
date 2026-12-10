package docscheck

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Metrics, alerts and dashboards are Shapebox's (docs/design/rename-shapebox.md
// §4, rename slice R7; owner answers Q2 and Q3): every metric family is
// shapebox_*, every alert Shapebox*, every alert runbook anchor #shapebox…,
// the scrape jobs are shapebox-control-plane and shapebox-node-agent, and the
// dashboard uids are shapebox-*. Q3 means no dual export and no recording-rule
// aliases, so the old names must not come back anywhere in live code,
// packaging, lab tooling or documentation.
//
// TestMetricNamesAreShapebox reads every file of the repository except the
// historical records (dated reports, the M5 runbooks) and the rename plan,
// which quote the old names on purpose. It refuses
//   - an agents_cloud_<name> token (a metric family or family prefix), unless
//     the token is one of metricResidueTokens: database, role and nftables
//     names that share the prefix and belong to other slices;
//   - the metric prefix "agents_cloud" as a Go string literal, outside the
//     files that use it as a database name (metricPrefixLiteralFiles);
//   - an AgentsCloud alert name and an #agentscloud… runbook anchor;
//   - the old scrape job names in a job matcher, a scrape config, a
//     rulecheck option or as a code span (a docs table cell), and an
//     agents-cloud- dashboard uid;
//   - the old product name anywhere in the shipped rules, their promtool
//     tests and the dashboards (a dashboard or panel title, a description).

// metricResidueTokens are the agents_cloud_ tokens that are not metrics: the
// lab hosts' disposable database that the lab tools require (the tests and
// CI use shapebox_test since rename slice R10; TestTestEnvNamesAreShapebox
// lists the lab files), the operator database names and roles and
// the restore target (R8), the deny probe's and the lab drills' nftables
// tables, a lab Terraform variable, and the backup textfile name that lives
// under the backup's on-host metrics directory (R8). Each must still occur,
// so the list shrinks when those slices rename them.
var metricResidueTokens = map[string]bool{
	"agents_cloud_test":          true,
	"agents_cloud_restored":      true,
	"agents_cloud_owner":         true,
	"agents_cloud_cp":            true,
	"agents_cloud_backup_verify": true,
	"agents_cloud_missing_db":    true,
	"agents_cloud_probe":         true,
	"agents_cloud_probe2":        true,
	"agents_cloud_drill":         true,
	"agents_cloud_enabled":       true,
	"agents_cloud_backup.prom":   true,
}

// metricPrefixLiteralFiles hold "agents_cloud" as the development compose
// database user and name (R8 renames it with the compose defaults).
var metricPrefixLiteralFiles = map[string]bool{
	"internal/devcompose/init.go":      true,
	"internal/devcompose/init_test.go": true,
}

// metricResidueSkipped are the files that keep the old names on purpose.
var metricResidueSkipped = regexp.MustCompile(`^(docs/reports/|docs/runbooks/m5-[^/]*\.md$|docs/design/rename-shapebox\.md$|internal/docscheck/(metric_names|product_name|wire_identifiers|release_name|cli_name|test_env_names)_test\.go$)`)

var (
	// The token (group 1) runs to the end of the name; ".prom" is kept so
	// the backup textfile name can be told from the backup metric families.
	// It must start a name: at the line start, after a character that is not
	// part of a name, or after a backslash escape (`\n` in an exposition
	// literal). After a letter, digit or underscore it is part of another
	// identifier, such as the witness driver's stop_unit_agents_cloud_node.
	oldMetricRE        = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\\]|\\[A-Za-z]?)(agents_cloud_[A-Za-z0-9_]*(?:\.prom)?)`)
	oldMetricPrefixRE  = regexp.MustCompile(`"agents_cloud"`)
	oldAlertRE         = regexp.MustCompile(`AgentsCloud`)
	oldAnchorRE        = regexp.MustCompile(`(?i)#agentscloud[a-z]`)
	oldJobRE           = regexp.MustCompile(`(?:\bjob\s*(?:=~|!=|!~|=)\s*\\?"|\bjob_name:\s*|\bJob:\s*"|(?:scrape )?job ` + "`" + `)agents-cloud-(?:control-plane|node-agent)\b`)
	oldDashboardUIDRE  = regexp.MustCompile(`"uid":\s*"agents-cloud-`)
	oldDashboardTagRE  = regexp.MustCompile(`"tags":\s*\[[^\]]*"agents-cloud"`)
	oldRulecheckUIDRE  = regexp.MustCompile("`\\^agents-cloud-")
	oldRulecheckNameRE = regexp.MustCompile("`\\^AgentsCloud")
	oldJobCodeRE       = regexp.MustCompile("`agents-cloud-(?:control-plane|node-agent)`")
	// The shipped rules and dashboards name no unit, path or account, so
	// the old product name has no business there in any spelling.
	oldPackagingNameRE = regexp.MustCompile(`(?i)agents[ _-]?cloud`)
	oldPackagingFiles  = regexp.MustCompile(`^packaging/(grafana|prometheus)/`)
)

type repoText struct{ path, text string }

// readRepoTexts returns every text file of the repository that the guard
// checks. It skips .git, node_modules and every private/ directory (evidence
// folders keep material there that must not be read), files holding a NUL
// byte, and metricResidueSkipped.
func readRepoTexts(t *testing.T) []repoText {
	t.Helper()
	var out []repoText
	err := filepath.WalkDir(repoRoot, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			switch e.Name() {
			case ".git", "node_modules", "private":
				return filepath.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if metricResidueSkipped.MatchString(rel) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		out = append(out, repoText{rel, string(b)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func checkMetricNames(files []repoText) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		for i, line := range strings.Split(f.text, "\n") {
			at := f.path + ":" + strconv.Itoa(i+1) + ": "
			for _, m := range oldMetricRE.FindAllStringSubmatch(line, -1) {
				tok := m[1]
				if metricResidueTokens[tok] {
					seen[tok] = true
					continue
				}
				out = append(out, at+tok+" is an old metric name; metric families are shapebox_* (no dual export, Q3)")
			}
			if oldMetricPrefixRE.MatchString(line) && strings.HasSuffix(f.path, ".go") {
				if metricPrefixLiteralFiles[f.path] {
					seen[f.path] = true
				} else {
					out = append(out, at+`"agents_cloud" is the old metric prefix; use "shapebox"`)
				}
			}
			for _, c := range []struct {
				re  *regexp.Regexp
				why string
			}{
				{oldAlertRE, "an old alert name; alerts are Shapebox*"},
				{oldAnchorRE, "an old alert runbook anchor; anchors are #shapebox…"},
				{oldJobRE, "an old scrape job name; the jobs are shapebox-control-plane and shapebox-node-agent"},
				{oldJobCodeRE, "an old scrape job name; the jobs are shapebox-control-plane and shapebox-node-agent"},
				{oldDashboardUIDRE, "an old dashboard uid; dashboard uids are shapebox-*"},
				{oldRulecheckUIDRE, "an old dashboard uid pattern; rulecheck requires shapebox-*"},
				{oldRulecheckNameRE, "an old alert name pattern; rulecheck requires Shapebox*"},
			} {
				if m := c.re.FindString(line); m != "" {
					out = append(out, at+strconv.Quote(m)+" is "+c.why)
				}
			}
			if oldPackagingFiles.MatchString(f.path) {
				if m := oldPackagingNameRE.FindString(line); m != "" {
					out = append(out, at+strconv.Quote(m)+" is the old product name in shipped rules or dashboards; they say Shapebox")
				}
			}
		}
		// Dashboard tags span lines: match them on the whole file.
		if m := oldDashboardTagRE.FindString(f.text); m != "" {
			out = append(out, f.path+": "+strconv.Quote(m)+" is an old dashboard tag; the tag is shapebox")
		}
	}
	for tok := range metricResidueTokens {
		if !seen[tok] {
			out = append(out, "allowed non-metric token "+tok+" is gone; remove it from metricResidueTokens")
		}
	}
	for f := range metricPrefixLiteralFiles {
		if !seen[f] {
			out = append(out, f+`: allowed "agents_cloud" literal is gone; remove the file from metricPrefixLiteralFiles`)
		}
	}
	sort.Strings(out)
	return out
}

func TestMetricNamesAreShapebox(t *testing.T) {
	files := readRepoTexts(t)
	// A floor that catches a walk that silently reads nothing.
	if len(files) < 3000 {
		t.Fatalf("read only %d files; has the repository layout changed?", len(files))
	}
	n := 0
	for _, f := range files {
		n += strings.Count(f.text, "shapebox_")
	}
	if n < 1000 {
		t.Fatalf("found only %d shapebox_ occurrences; were the metric names renamed again?", n)
	}
	if p := checkMetricNames(files); len(p) != 0 {
		t.Fatalf("old metric, alert, job or dashboard names (rename slice R7):\n%s", strings.Join(p, "\n"))
	}
}

func TestMetricNamesSkipOnlyHistoricalRecords(t *testing.T) {
	for p, want := range map[string]bool{
		"docs/reports/ops36-node-ca-replacement-container-drill-2026-12-04.md": true,
		"docs/reports/evidence/x/y.log":                                        true,
		"docs/runbooks/m5-lab02-installed-transition.md":                       true,
		"docs/design/rename-shapebox.md":                                       true,
		"docs/runbooks/alerts.md":                                              false,
		"docs/runbooks/lw4-create-family-kills.md":                             false,
		"docs/runbooks/sub/m5-x.md":                                            false,
		"packaging/prometheus/control-plane-alerts.yml":                        false,
		"scripts/lab/lw_lab02/lw4-ops10-observe.sh":                            false,
		"internal/docscheck/cli_name_test.go":                                  true,
		"internal/docscheck/test_env_names_test.go":                            true,
		"internal/docscheck/docscheck_test.go":                                 false,
	} {
		if got := metricResidueSkipped.MatchString(p); got != want {
			t.Errorf("metricResidueSkipped.MatchString(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestMetricNameGuardRefuses runs the guard over planted text.
func TestMetricNameGuardRefuses(t *testing.T) {
	base := func() []repoText {
		var allowed []string
		for tok := range metricResidueTokens {
			allowed = append(allowed, tok)
		}
		files := []repoText{
			{"cmd/control-plane/metrics.go", `metrics.RegisterBuildInfo(r, "shapebox", "control-plane") // shapebox_build_info`},
			{"docs/notes.md", strings.Join(allowed, " ") + " unit_agents_cloud_node"},
		}
		for f := range metricPrefixLiteralFiles {
			files = append(files, repoText{f, `url.UserPassword("agents_cloud", p)`})
		}
		return files
	}
	clean := base()
	if p := checkMetricNames(clean); len(p) != 0 {
		t.Fatalf("an allowed token, word-joined name or allowed literal was refused: %v", p)
	}
	only := func(extra ...repoText) []repoText { return append(clean[:len(clean):len(clean)], extra...) }
	for name, c := range map[string]struct {
		files []repoText
		want  string
	}{
		"go family":         {only(repoText{"cmd/node-agent/metrics.go", `Name: "agents_cloud_node_heartbeats_total"`}), "old metric name"},
		"family prefix":     {only(repoText{"internal/cprecovery/schedule.go", `const BackupMetricPrefix = "agents_cloud_backup_"`}), "old metric name"},
		"rule expr":         {only(repoText{"packaging/prometheus/x.yml", `expr: agents_cloud_backup_last_run_success == 0`}), "old metric name"},
		"dashboard expr":    {only(repoText{"packaging/grafana/x.json", `"expr": "sum(rate(agents_cloud_http_requests_total{job=\"shapebox-control-plane\"}[5m]))"`}), "old metric name"},
		"lab script":        {only(repoText{"scripts/lab/x.py", `RSS = "agents_cloud_process_resident_memory_bytes"`}), "old metric name"},
		"doc":               {only(repoText{"docs/observability.md", "| `agents_cloud_nodes` | gauge |"}), "old metric name"},
		"escaped newline":   {only(repoText{"internal/createkill/absence_test.go", `c0Text = "shapebox_capacity_reserved{resource=\"vcpu\"} 0\nagents_cloud_capacity_reserved{resource=\"memory_mib\"} 0\n"`}), "agents_cloud_capacity_reserved is an old metric name"},
		"escaped alert":     {only(repoText{"cmd/x_test.go", `"a\nAgentsCloudNodeCA"`}), "old alert name"},
		"allowed lookalike": {only(repoText{"docs/x.md", "agents_cloud_test_metric_total agents_cloud_backup_stored_bytes"}), "old metric name"},
		"prefix literal":    {only(repoText{"cmd/node-agent/metrics.go", `metrics.RegisterProcessMetrics(r, "agents_cloud")`}), "old metric prefix"},
		"alert":             {only(repoText{"packaging/prometheus/x.yml", `- alert: AgentsCloudBackupFailed`}), "old alert name"},
		"alert wildcard":    {only(repoText{"packaging/grafana/x.json", `"description": "(AgentsCloud*MetricsRefused)"`}), "old alert name"},
		"anchor":            {only(repoText{"packaging/prometheus/x.yml", `runbook_url: docs/runbooks/alerts.md#agentscloudbackupfailed`}), "old alert runbook anchor"},
		"job matcher":       {only(repoText{"packaging/prometheus/x.yml", `expr: up{job="agents-cloud-control-plane"} == 0`}), "old scrape job"},
		"job escaped":       {only(repoText{"packaging/grafana/x.json", `"expr": "up{job=\"agents-cloud-node-agent\"}"`}), "old scrape job"},
		"job config":        {only(repoText{"docs/runbooks/alerts.md", `  - job_name: agents-cloud-control-plane`}), "old scrape job"},
		"job option":        {only(repoText{"cmd/node-agent/alert_rules_test.go", `rulecheck.DashboardOptions{Job: "agents-cloud-node-agent"}`}), "old scrape job"},
		"job prose":         {only(repoText{"docs/observability.md", "(scrape job `agents-cloud-control-plane`) and"}), "old scrape job"},
		"job table cell":    {only(repoText{"docs/observability.md", "| [`node-agent.json`](../packaging/grafana/node-agent.json) | `agents-cloud-node-agent` | agent |"}), "old scrape job"},
		"dashboard title":   {only(repoText{"packaging/grafana/x.json", `  "title": "Agents Cloud control plane",`}), "old product name in shipped rules or dashboards"},
		"rule description":  {only(repoText{"packaging/prometheus/tests/x.test.yml", `              summary: "agents-cloud node agent is down"`}), "old product name in shipped rules or dashboards"},
		"dashboard uid":     {only(repoText{"packaging/grafana/x.json", `  "uid": "agents-cloud-backup",`}), "old dashboard uid"},
		"dashboard tag":     {only(repoText{"packaging/grafana/x.json", "  \"tags\": [\n    \"agents-cloud\"\n  ],"}), "old dashboard tag"},
		"rulecheck uid":     {only(repoText{"internal/metrics/rulecheck/dashboard.go", "regexp.MustCompile(`^agents-cloud-[a-z0-9-]{1,26}$`)"}), "old dashboard uid pattern"},
		"rulecheck alert":   {only(repoText{"internal/metrics/rulecheck/rules.go", "regexp.MustCompile(`^AgentsCloud[A-Z][A-Za-z0-9]*$`)"}), "old alert name"},
		"stale token":       {append([]repoText{clean[0]}, clean[2:]...), "allowed non-metric token"},
		"stale literal":     {[]repoText{clean[0], clean[1]}, "allowed \"agents_cloud\" literal is gone"},
	} {
		if p := checkMetricNames(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
