package docscheck

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The register's counters (Summary, each section's "N findings." line and the
// "Findings fixed during review" counts) are generated from the finding rows
// by scripts/ci/register_counts.py --fix, which the coordinator runs in its
// own PRs. PRs that add or change rows leave every counter alone, so the
// counters may lag the rows between refreshes. checkCounters recounts every
// row and returns two lists: row problems, which always fail docscheck, and
// counter drift, which fails only in strict mode (strictCountsEnv=1, as in
// register_counts.py --check). Parallel PRs that each edited the same counter
// lines conflicted on every merge; generated counters remove those edits.

// strictCountsEnv makes TestRegisterCounters fail on counter drift too.
const strictCountsEnv = "SHAPEBOX_REGISTER_COUNTS_STRICT"

var (
	severities = []string{"blocker", "high", "medium", "low"}
	statuses   = []string{"open", "needs-lab-evidence", "accepted-risk-proposed", "accepted-risk", "fixed"}
	// categories is the closed set of Category cells. A new category needs
	// an entry here and in scripts/ci/register_counts.py.
	categories = []string{"security", "reliability", "operability", "test-infra"}

	findingRowRE    = regexp.MustCompile(`^\| *<a name="([^"]*)"></a>\*\*(([A-Z]+)-\d+)\*\*`)
	groupHeaderRE   = regexp.MustCompile(`^### ([A-Z]+) — .*?(?:\((\d+) findings?\))?$`)
	groupCountRE    = regexp.MustCompile(`^(\d+) findings?\.$`)
	labelledCountRE = regexp.MustCompile(`([a-z-]+): \*\*(\d+)\*\*`)
	leadingWordRE   = regexp.MustCompile(`^[a-z-]+`)
	separatorRE     = regexp.MustCompile(`^\|(?: *:?-+:? *\|)+ *$`)
	groupLinkRE     = regexp.MustCompile(`^\[([A-Z]+)\]\(`)
	reviewSummaryRE = regexp.MustCompile(`^- Found by review and fixed: \*\*(\d+)\*\*\. Found by review and not yet fixed: \*\*(\d+)\*\*\.$`)
	reviewFixedRE   = regexp.MustCompile(`^\*\*(\d+)\*\* register entries were found by a review pass and fixed`)
	reviewOpenRE    = regexp.MustCompile(`Another (\d+) review-found entries are still open`)
)

type finding struct {
	id               string
	line             int
	group            string
	severity, status string
	category         string
	review           bool
}

// tally holds counts keyed by a severity, a status, a category or one of
// "findings", "review-fixed" and "review-unfixed".
type tally map[string]int

func (t tally) add(f finding) {
	t["findings"]++
	t[f.severity]++
	t[f.status]++
	t["category:"+f.category]++
	if f.review {
		if f.status == "fixed" {
			t["review-fixed"]++
		} else {
			t["review-unfixed"]++
		}
	}
}

// splitRow splits a GFM table row into trimmed cells. As in GFM, `\|` is a
// literal pipe even inside a code span, and an unescaped `|` always ends a
// cell, code span or not.
func splitRow(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	if strings.HasSuffix(row, "|") && !strings.HasSuffix(row, `\|`) {
		row = row[:len(row)-1]
	}
	var cells []string
	var cell strings.Builder
	for i := 0; i < len(row); i++ {
		switch {
		case row[i] == '\\' && i+1 < len(row) && row[i+1] == '|':
			cell.WriteByte('|')
			i++
		case row[i] == '|':
			cells = append(cells, strings.TrimSpace(cell.String()))
			cell.Reset()
		default:
			cell.WriteByte(row[i])
		}
	}
	return append(cells, strings.TrimSpace(cell.String()))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// parseFindings reads every finding row under "## Register". A row is
// `| ID | Finding | Category | Severity — rationale | Status[ · review] |
// Evidence | Owner |`; the status cell starts with one of statuses and may
// carry a parenthesised reference. It also returns each group header's stated
// count, keyed by group, with the line it sits on.
func parseFindings(lines []string) (findings []finding, stated map[string][2]int, problems []string) {
	stated = map[string][2]int{}
	inRegister := false
	group := ""
	defined := map[string]int{}
	var ids []rowID
	tableRow := 0
	for i, l := range lines {
		at := i + 1
		if strings.HasPrefix(l, "|") {
			tableRow++
		} else {
			tableRow = 0
		}
		if strings.HasPrefix(l, "## ") {
			inRegister = l == "## Register"
			group = ""
			continue
		}
		if !inRegister {
			continue
		}
		if m := groupHeaderRE.FindStringSubmatch(l); m != nil {
			group = m[1]
			if m[2] != "" {
				n, _ := strconv.Atoi(m[2])
				stated[group] = [2]int{n, at}
			}
			continue
		}
		if m := groupCountRE.FindStringSubmatch(strings.TrimSpace(l)); m != nil && group != "" {
			if _, ok := stated[group]; !ok {
				n, _ := strconv.Atoi(m[1])
				stated[group] = [2]int{n, at}
			}
			continue
		}
		if !strings.HasPrefix(l, "|") || tableRow == 1 || (tableRow == 2 && separatorRE.MatchString(l)) {
			continue
		}
		where := fmt.Sprintf("findings-register.md:%d", at)
		m := findingRowRE.FindStringSubmatch(l)
		if m == nil {
			// A row that lost its anchor or has a malformed ID would
			// otherwise drop out of every count without a word.
			problems = append(problems, fmt.Sprintf("%s: table row is not a finding row: want `| <a name=\"sec-01\"></a>**SEC-01** | ...` (anchor lost or ID malformed?)", where))
			continue
		}
		anchor, id := m[1], m[2]
		ids = append(ids, rowID{at, m[3], strings.TrimPrefix(id, m[3]+"-")})
		if first, dup := defined[id]; dup {
			problems = append(problems, fmt.Sprintf("%s: %s is also defined at line %d", where, id, first))
		} else {
			defined[id] = at
		}
		if anchor != strings.ToLower(id) {
			problems = append(problems, fmt.Sprintf("%s: anchor %q is not %q", where, anchor, strings.ToLower(id)))
		}
		cells := splitRow(l)
		if len(cells) != 7 {
			problems = append(problems, fmt.Sprintf("%s: finding row has %d cells, want 7 (escape a literal | as \\| even inside a code span)", where, len(cells)))
			continue
		}
		f := finding{id: id, line: at, group: m[3], category: cells[2]}
		if group != "" && f.group != group {
			problems = append(problems, fmt.Sprintf("%s: %s row sits under the %s section", where, f.group, group))
		}
		if !contains(categories, f.category) {
			problems = append(problems, fmt.Sprintf("%s: category %q is not one of %v", where, f.category, categories))
			continue
		}
		f.severity = leadingWordRE.FindString(cells[3])
		if !contains(severities, f.severity) {
			problems = append(problems, fmt.Sprintf("%s: severity %q is not one of %v", where, f.severity, severities))
			continue
		}
		status := cells[4]
		if strings.HasSuffix(status, "· review") {
			f.review = true
			status = strings.TrimSpace(strings.TrimSuffix(status, "· review"))
		}
		f.status = leadingWordRE.FindString(status)
		if !contains(statuses, f.status) || (len(status) > len(f.status) && status[len(f.status)] != ' ') {
			problems = append(problems, fmt.Sprintf("%s: status %q does not start with one of %v", where, cells[4], statuses))
			continue
		}
		findings = append(findings, f)
	}
	problems = append(problems, idWidthProblems(ids)...)
	sortProblems(problems)
	return findings, stated, problems
}

// rowID is one finding row's ID: its line, group and number as written.
type rowID struct {
	line          int
	group, digits string
}

// idWidthProblems checks that each ID's number is zero-padded to its group's
// width: the digit count of the group's lowest-numbered ID (CKP-01 gives 2,
// TST-001 gives 3; of two rows with the lowest number, the longer). IDs
// above the padding keep all their digits, so CKP-114 passes while CKP-003
// and TST-03 fail. The lowest ID does not change as a group grows, so the
// width never flips (a most-common-width rule would flip CKP at CKP-200).
func idWidthProblems(ids []rowID) []string {
	type low struct{ n, width int }
	lowest := map[string]low{}
	for _, r := range ids {
		n, _ := strconv.Atoi(r.digits)
		l, ok := lowest[r.group]
		if !ok || n < l.n || (n == l.n && len(r.digits) > l.width) {
			lowest[r.group] = low{n, len(r.digits)}
		}
	}
	var problems []string
	for _, r := range ids {
		n, _ := strconv.Atoi(r.digits)
		l := lowest[r.group]
		if want := fmt.Sprintf("%0*d", l.width, n); r.digits != want {
			problems = append(problems, fmt.Sprintf("findings-register.md:%d: ID %s-%s is malformed: want %s-%s (%d-digit padding, as the lowest %s ID %s-%0*d)", r.line, r.group, r.digits, r.group, want, l.width, r.group, r.group, l.width, l.n))
		}
	}
	return problems
}

// checkCounters recounts the finding rows of register. problems lists
// malformed rows and missing counters (a group with no section count or
// Summary row, a counter whose wording changed): these always fail. drift
// lists one message per counter that disagrees with the rows: it fails only
// in strict mode.
func checkCounters(register string) (problems, drift []string) {
	lines := strings.Split(register, "\n")
	findings, stated, problems := parseFindings(lines)
	total := tally{}
	groups := map[string]tally{}
	for _, f := range findings {
		total.add(f)
		if groups[f.group] == nil {
			groups[f.group] = tally{}
		}
		groups[f.group].add(f)
	}
	compare := func(at int, what string, says, rows int) {
		if says != rows {
			drift = append(drift, fmt.Sprintf("findings-register.md:%d: %s says %d, rows give %d", at, what, says, rows))
		}
	}

	var seenGroups []string
	for g, s := range stated {
		seenGroups = append(seenGroups, g)
		compare(s[1], "section "+g+" findings count", s[0], groups[g]["findings"])
	}
	for g := range groups {
		if _, ok := stated[g]; !ok {
			problems = append(problems, fmt.Sprintf("findings-register.md: group %s has rows but no \"N findings.\" section count", g))
		}
	}

	inSummary, inReviewSection := false, false
	var header []string
	tableGroups := map[string]bool{}
	sawTotal := false
	labelled := map[string]bool{}
	for i, l := range lines {
		at := i + 1
		if strings.HasPrefix(l, "## ") {
			inSummary = l == "## Summary"
			inReviewSection = l == "## Findings fixed during review"
			header = nil
			continue
		}
		if inReviewSection {
			if m := reviewFixedRE.FindStringSubmatch(l); m != nil {
				n, _ := strconv.Atoi(m[1])
				compare(at, "\"Findings fixed during review\" fixed count", n, total["review-fixed"])
				labelled["review-section-fixed"] = true
			}
			if m := reviewOpenRE.FindStringSubmatch(l); m != nil {
				n, _ := strconv.Atoi(m[1])
				compare(at, "\"Findings fixed during review\" still-open count", n, total["review-unfixed"])
				labelled["review-section-open"] = true
			}
			continue
		}
		if !inSummary {
			continue
		}
		for _, prefix := range []string{"- Severity (proposed):", "- Status:", "- Category:"} {
			if !strings.HasPrefix(l, prefix) {
				continue
			}
			labelled[prefix] = true
			name := strings.TrimSuffix(strings.TrimPrefix(prefix, "- "), ":")
			got := map[string]bool{}
			for _, m := range labelledCountRE.FindAllStringSubmatch(l, -1) {
				n, _ := strconv.Atoi(m[2])
				key := m[1]
				if prefix == "- Category:" {
					key = "category:" + key
				}
				got[key] = true
				compare(at, fmt.Sprintf("%s line %s", name, m[1]), n, total[key])
			}
			want := severities
			if prefix == "- Status:" {
				want = statuses
			} else if prefix == "- Category:" {
				want = nil
				for k := range total {
					if strings.HasPrefix(k, "category:") {
						want = append(want, k)
					}
				}
				sort.Strings(want)
			}
			for _, k := range want {
				if !got[k] {
					drift = append(drift, fmt.Sprintf("findings-register.md:%d: %s line has no %s count (rows give %d)", at, name, strings.TrimPrefix(k, "category:"), total[k]))
				}
			}
		}
		if m := reviewSummaryRE.FindStringSubmatch(l); m != nil {
			labelled["review-summary"] = true
			fixed, _ := strconv.Atoi(m[1])
			unfixed, _ := strconv.Atoi(m[2])
			compare(at, "Summary found-by-review-and-fixed count", fixed, total["review-fixed"])
			compare(at, "Summary found-by-review-not-yet-fixed count", unfixed, total["review-unfixed"])
		}
		if !strings.HasPrefix(l, "|") {
			header = nil
			continue
		}
		cells := splitRow(l)
		if header == nil {
			header = cells
			continue
		}
		var counts tally
		var name string
		if m := groupLinkRE.FindStringSubmatch(cells[0]); m != nil {
			name = "group " + m[1] + " row"
			tableGroups[m[1]] = true
			counts = groups[m[1]]
			if counts == nil {
				counts = tally{}
			}
		} else if cells[0] == "**Total**" {
			name, counts, sawTotal = "Total row", total, true
		} else {
			continue
		}
		if len(cells) != len(header) {
			problems = append(problems, fmt.Sprintf("findings-register.md:%d: %s has %d cells, header has %d", at, name, len(cells), len(header)))
			continue
		}
		for j := 1; j < len(cells); j++ {
			col := strings.ToLower(header[j])
			n, err := strconv.Atoi(strings.Trim(cells[j], "*"))
			if err != nil {
				problems = append(problems, fmt.Sprintf("findings-register.md:%d: %s %s column %q is not a number", at, name, col, cells[j]))
				continue
			}
			compare(at, fmt.Sprintf("%s %s column", name, col), n, counts[col])
		}
	}
	for g := range groups {
		if !tableGroups[g] {
			problems = append(problems, fmt.Sprintf("findings-register.md: group %s has rows but no Summary table row", g))
		}
	}
	for _, k := range []string{"- Severity (proposed):", "- Status:", "- Category:", "review-summary", "review-section-fixed", "review-section-open"} {
		if !labelled[k] {
			problems = append(problems, fmt.Sprintf("findings-register.md: counter %q not found; has its wording changed?", k))
		}
	}
	if !sawTotal {
		problems = append(problems, "findings-register.md: Summary table has no **Total** row")
	}
	sortProblems(problems)
	sortProblems(drift)
	return problems, drift
}

// counterFailures returns what fails docscheck: the row problems, plus the
// counter drift when strict.
func counterFailures(register string, strict bool) []string {
	problems, drift := checkCounters(register)
	if strict {
		problems = append(problems, drift...)
		sortProblems(problems)
	}
	return problems
}

// sortProblems orders messages by register line so output is stable.
func sortProblems(p []string) {
	lineOf := func(s string) int {
		rest := strings.TrimPrefix(s, "findings-register.md:")
		n, _ := strconv.Atoi(strings.SplitN(rest, ":", 2)[0])
		return n
	}
	sort.SliceStable(p, func(i, j int) bool { return lineOf(p[i]) < lineOf(p[j]) })
}

func TestRegisterCounters(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	findings, _, _ := parseFindings(strings.Split(register, "\n"))
	if len(findings) < 600 {
		t.Fatalf("parsed only %d finding rows; has the row format changed?", len(findings))
	}
	strict := os.Getenv(strictCountsEnv) == "1"
	problems, drift := checkCounters(register)
	for _, p := range problems {
		t.Error(p)
	}
	for _, d := range drift {
		if strict {
			t.Error(d + " — run python3 scripts/ci/register_counts.py --fix")
		} else {
			t.Log(d + " (generated counter not yet refreshed; fails only with " + strictCountsEnv + "=1)")
		}
	}
}

func TestSplitRowEscapedPipes(t *testing.T) {
	got := splitRow("| a | `x \\| y` | b\\|c |")
	want := []string{"a", "`x | y`", "b|c"}
	if strings.Join(got, "¦") != strings.Join(want, "¦") {
		t.Fatalf("splitRow = %q, want %q", got, want)
	}
	if n := len(splitRow("| a | `x | y` | b |")); n != 4 {
		t.Fatalf("an unescaped pipe in a code span splits the cell as in GFM: got %d cells, want 4", n)
	}
}

// python3 returns the python3 on PATH. Without one the caller is skipped
// locally, but fails in CI (GITHUB_ACTIONS or CI set to true): the lint job's
// golang image ships python3, and a missing one there must not silently turn
// the Python/Go comparison off.
func python3(t *testing.T, why string) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err == nil {
		return py
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("CI") == "true" {
		t.Fatalf("%s (CI must run this test: install python3 in the job image)", why)
	}
	t.Skip(why)
	return ""
}

// currentRegister returns the real register with current counters. Between
// coordinator refreshes the committed counters lag the rows, so it then
// refreshes a copy with register_counts.py --fix; it skips only when the
// counters lag and python3 is missing.
func currentRegister(t *testing.T) string {
	t.Helper()
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	if p := counterFailures(register, false); len(p) != 0 {
		t.Fatalf("real register has row errors: %q", p)
	}
	if len(counterFailures(register, true)) == 0 {
		return register
	}
	py := python3(t, "register counters lag the rows and python3 is not on PATH to refresh a copy")
	f := filepath.Join(t.TempDir(), "register.md")
	if err := os.WriteFile(f, []byte(register), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-B", filepath.Join(repoRoot, "scripts", "ci", "register_counts.py"), "--fix", "--file", f, "--stamp", "0000000")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("register_counts.py --fix: %v\n%s", err, out)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if p := counterFailures(string(b), true); len(p) != 0 {
		t.Fatalf("refreshed copy still fails the strict check: %q", p)
	}
	return string(b)
}

// TestRegisterCountersFailOnInjectedStaleCounter edits one counter of each
// kind in a copy of the real register and expects exactly one precise message.
func TestRegisterCountersFailOnInjectedStaleCounter(t *testing.T) {
	register := currentRegister(t)
	lines := strings.Split(register, "\n")
	lineOf := func(pred func(string) bool) int {
		for i, l := range lines {
			if pred(l) {
				return i
			}
		}
		t.Fatal("no matching line")
		return 0
	}
	// bump replaces the first count matched by re on line i with count+1
	// and returns the edited register and the original count.
	bump := func(i int, re *regexp.Regexp) (string, int) {
		m := re.FindStringSubmatchIndex(lines[i])
		if m == nil {
			t.Fatalf("line %d %q does not match %s", i+1, lines[i], re)
		}
		n, _ := strconv.Atoi(lines[i][m[2]:m[3]])
		edited := append([]string(nil), lines...)
		edited[i] = lines[i][:m[2]] + strconv.Itoa(n+1) + lines[i][m[3]:]
		return strings.Join(edited, "\n"), n
	}
	hasPrefix := func(p string) func(string) bool { return func(l string) bool { return strings.HasPrefix(l, p) } }
	cases := []struct {
		name string
		line int
		re   *regexp.Regexp
		what string
	}{
		{"total row", lineOf(hasPrefix("| **Total** |")), regexp.MustCompile(`^\| \*\*Total\*\* \| \*\*\d+\*\* \| \*\*(\d+)\*\*`), "Total row blocker column"},
		{"group row", lineOf(hasPrefix("| [SEC](")), regexp.MustCompile(`\| (\d+) \|$`), "group SEC row fixed column"},
		{"group row findings", lineOf(hasPrefix("| [TST](")), regexp.MustCompile(`^\|[^|]*\| (\d+) \|`), "group TST row findings column"},
		{"status line", lineOf(hasPrefix("- Status:")), regexp.MustCompile(`needs-lab-evidence: \*\*(\d+)\*\*`), "Status line needs-lab-evidence"},
		{"severity line", lineOf(hasPrefix("- Severity (proposed):")), regexp.MustCompile(`high: \*\*(\d+)\*\*`), "Severity (proposed) line high"},
		{"category line", lineOf(hasPrefix("- Category:")), regexp.MustCompile(`security: \*\*(\d+)\*\*`), "Category line security"},
		{"section header", lineOf(func(l string) bool { return groupCountRE.MatchString(l) }), regexp.MustCompile(`^(\d+)`), "section SEC findings count"},
		{"review fixed", lineOf(hasPrefix("- Found by review")), regexp.MustCompile(`fixed: \*\*(\d+)\*\*`), "Summary found-by-review-and-fixed count"},
		{"review open", lineOf(hasPrefix("- Found by review")), regexp.MustCompile(`not yet fixed: \*\*(\d+)\*\*`), "Summary found-by-review-not-yet-fixed count"},
		{"review section fixed", lineOf(func(l string) bool { return reviewFixedRE.MatchString(l) }), regexp.MustCompile(`^\*\*(\d+)\*\*`), "\"Findings fixed during review\" fixed count"},
		{"review section open", lineOf(func(l string) bool { return reviewOpenRE.MatchString(l) }), regexp.MustCompile(`Another (\d+)`), "\"Findings fixed during review\" still-open count"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			edited, n := bump(c.line, c.re)
			want := fmt.Sprintf("findings-register.md:%d: %s says %d, rows give %d", c.line+1, c.what, n+1, n)
			if got := counterFailures(edited, false); len(got) != 0 {
				t.Fatalf("non-strict: problems %q, want none (counter drift must not fail a PR)", got)
			}
			got := counterFailures(edited, true)
			if len(got) != 1 || got[0] != want {
				t.Fatalf("strict: problems %q, want [%q]", got, want)
			}
		})
	}

	t.Run("row status change", func(t *testing.T) {
		// Changing one row from open to fixed without touching any counter
		// must be caught by every counter that covers it.
		i := lineOf(func(l string) bool { return strings.HasPrefix(l, `| <a name="sec-01">`) })
		edited := append([]string(nil), lines...)
		edited[i] = strings.Replace(lines[i], " | open | ", " | fixed | ", 1)
		if p := counterFailures(strings.Join(edited, "\n"), false); len(p) != 0 {
			t.Fatalf("non-strict: problems %q, want none", p)
		}
		got := strings.Join(counterFailures(strings.Join(edited, "\n"), true), "\n")
		for _, w := range []string{"Status line open says", "Status line fixed says", "group SEC row open column", "group SEC row fixed column", "Total row open column", "Total row fixed column"} {
			if !strings.Contains(got, w) {
				t.Errorf("missing %q in:\n%s", w, got)
			}
		}
	})

	t.Run("unescaped pipe", func(t *testing.T) {
		i := lineOf(func(l string) bool { return strings.HasPrefix(l, `| <a name="sec-01">`) })
		edited := append([]string(nil), lines...)
		edited[i] = strings.Replace(lines[i], " | open | ", " | open | `a|b` ", 1)
		got := counterFailures(strings.Join(edited, "\n"), false)
		want := fmt.Sprintf("findings-register.md:%d: finding row has 8 cells, want 7", i+1)
		for _, p := range got {
			if strings.HasPrefix(p, want) {
				return
			}
		}
		t.Fatalf("problems %q, want one with prefix %q", got, want)
	})

	t.Run("missing status key", func(t *testing.T) {
		// A labelled line that drops a status is drift: strict only.
		i := lineOf(hasPrefix("- Status:"))
		edited := append([]string(nil), lines...)
		edited[i] = regexp.MustCompile(` · accepted-risk-proposed: \*\*\d+\*\*`).ReplaceAllString(lines[i], "")
		if edited[i] == lines[i] {
			t.Fatalf("line %d %q has no accepted-risk-proposed count", i+1, lines[i])
		}
		if p := counterFailures(strings.Join(edited, "\n"), false); len(p) != 0 {
			t.Fatalf("non-strict: problems %q, want none", p)
		}
		got := counterFailures(strings.Join(edited, "\n"), true)
		want := fmt.Sprintf("findings-register.md:%d: Status line has no accepted-risk-proposed count", i+1)
		if len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Fatalf("strict: problems %q, want one with prefix %q", got, want)
		}
	})
}

// registerLines reads the real register and returns its lines and a finder
// for the first line matching pred.
func registerLines(t *testing.T) ([]string, func(func(string) bool) int) {
	t.Helper()
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	lines := strings.Split(register, "\n")
	return lines, func(pred func(string) bool) int {
		for i, l := range lines {
			if pred(l) {
				return i
			}
		}
		t.Fatal("no matching line")
		return 0
	}
}

func rowOf(id string) func(string) bool {
	return func(l string) bool {
		return strings.HasPrefix(l, `| <a name="`+strings.ToLower(id)+`"></a>**`+id+`**`)
	}
}

// withRowsAdded returns the register with one new open row inserted after
// each key row, in the group named by its value. Each new row copies its
// neighbour with a fresh ID (one above the group's highest), as a PR that
// adds a finding does, and touches no counter.
func withRowsAdded(lines []string, find func(func(string) bool) int, after map[string]string) string {
	edited := append([]string(nil), lines...)
	next := map[string]int{}
	for _, l := range lines {
		if m := findingRowRE.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(strings.TrimPrefix(m[2], m[3]+"-"))
			if n >= next[m[3]] {
				next[m[3]] = n + 1
			}
		}
	}
	// Insert from the bottom up so earlier indexes stay valid.
	type ins struct {
		at  int
		row string
	}
	var all []ins
	for prev, group := range after {
		i := find(rowOf(prev))
		id := fmt.Sprintf("%s-%0*d", group, len(prev)-len(group)-1, next[group])
		next[group]++
		row := strings.Replace(lines[i], `<a name="`+strings.ToLower(prev)+`"></a>**`+prev+`**`, `<a name="`+strings.ToLower(id)+`"></a>**`+id+`**`, 1)
		all = append(all, ins{i + 1, row})
	}
	sort.Slice(all, func(a, b int) bool { return all[a].at > all[b].at })
	for _, x := range all {
		edited = append(edited[:x.at], append([]string{x.row}, edited[x.at:]...)...)
	}
	return strings.Join(edited, "\n")
}

// TestRegisterCountersAddedRowsPassUnlessStrict is the PR case: rows are
// added to two groups without touching any counter. docscheck passes; the
// strict check (register_counts.py --check) reports each stale counter.
func TestRegisterCountersAddedRowsPassUnlessStrict(t *testing.T) {
	lines, find := registerLines(t)
	edited := withRowsAdded(lines, find, map[string]string{"SEC-01": "SEC", "TST-001": "TST"})
	if p := counterFailures(edited, false); len(p) != 0 {
		t.Fatalf("non-strict: problems %q, want none", p)
	}
	got := strings.Join(counterFailures(edited, true), "\n")
	for _, w := range []string{"section SEC findings count", "section TST findings count", "group SEC row findings column", "group TST row findings column", "Total row findings column"} {
		if !strings.Contains(got, w) {
			t.Errorf("strict: missing %q in:\n%s", w, got)
		}
	}
}

// registerErrorCase is a malformed copy of the real register. goWant is a
// prefix of a message docscheck must fail with even when not strict; pyWant,
// when set, is text register_counts.py must refuse it with (both modes,
// nothing written).
type registerErrorCase struct {
	name, register, goWant, pyWant string
}

// registerErrorCases edits one row or one counter line of the real register
// in each way that must fail without strict: the per-row checks, plus a
// counter line that is missing or unparsable.
func registerErrorCases(t *testing.T) []registerErrorCase {
	t.Helper()
	lines, find := registerLines(t)
	sec01 := find(rowOf("SEC-01"))
	sec03 := find(rowOf("SEC-03"))
	tst003 := find(rowOf("TST-003"))
	tst001 := find(rowOf("TST-001"))
	gov := find(func(l string) bool { return strings.HasPrefix(l, "| [GOV](") })
	total := find(func(l string) bool { return strings.HasPrefix(l, "| **Total** |") })
	status := find(func(l string) bool { return strings.HasPrefix(l, "- Status:") })
	secCount := find(func(l string) bool { return strings.HasPrefix(l, "### SEC — ") })
	for !groupCountRE.MatchString(strings.TrimSpace(lines[secCount])) {
		secCount++
	}
	edit := func(i int, from, to string) string {
		e := append([]string(nil), lines...)
		if !strings.Contains(e[i], from) {
			t.Fatalf("line %d has no %q", i+1, from)
		}
		e[i] = strings.Replace(e[i], from, to, 1)
		return strings.Join(e, "\n")
	}
	drop := func(i int) string {
		e := append([]string(nil), lines[:i]...)
		return strings.Join(append(e, lines[i+1:]...), "\n")
	}
	at := func(i int) string { return fmt.Sprintf("findings-register.md:%d: ", i+1) }
	const notRow = "table row is not a finding row"
	lastCell := regexp.MustCompile(`\| \d+ \|$`)
	govShort := append([]string(nil), lines...)
	govShort[gov] = lastCell.ReplaceAllString(lines[gov], "|")
	return []registerErrorCase{
		{"unknown category", edit(sec01, " | security | ", " | secruity | "), at(sec01) + `category "secruity" is not one of`, at(sec01) + `category "secruity" is not one of`},
		{"unknown severity", edit(sec01, " | blocker — ", " | critical — "), at(sec01) + `severity "critical" is not one of`, at(sec01) + `severity "critical" is not one of`},
		{"unknown status", edit(sec01, " | open | ", " | closed | "), at(sec01) + `status "closed" does not start with one of`, at(sec01) + `status "closed" does not start with one of`},
		{"status glued to text", edit(sec01, " | open | ", " | open(#1) | "), at(sec01) + `status "open(#1)" does not start with one of`, at(sec01) + `status "open(#1)" does not start with one of`},
		{"anchor", edit(sec01, `<a name="sec-01">`, `<a name="sec-1">`), at(sec01) + `anchor "sec-1" is not "sec-01"`, at(sec01) + `anchor "sec-1" is not "sec-01"`},
		// A row that no longer parses as a finding must fail, not drop out of
		// every count (--fix would otherwise write the smaller totals).
		{"anchor dropped", edit(sec01, `<a name="sec-01"></a>**SEC-01**`, `**SEC-01**`), at(sec01) + notRow, at(sec01) + notRow},
		{"anchor and bold dropped", edit(sec01, `<a name="sec-01"></a>**SEC-01**`, `SEC-01`), at(sec01) + notRow, at(sec01) + notRow},
		{"ID with a space", edit(sec01, `**SEC-01**`, `**SEC 01**`), at(sec01) + notRow, at(sec01) + notRow},
		{"ID lower case", edit(sec01, `**SEC-01**`, `**sec-01**`), at(sec01) + notRow, at(sec01) + notRow},
		{"ID short", edit(sec03, `<a name="sec-03"></a>**SEC-03**`, `<a name="sec-3"></a>**SEC-3**`), at(sec03) + "ID SEC-3 is malformed: want SEC-03", at(sec03) + "ID SEC-3 is malformed: want SEC-03"},
		{"ID long", edit(sec03, `<a name="sec-03"></a>**SEC-03**`, `<a name="sec-003"></a>**SEC-003**`), at(sec03) + "ID SEC-003 is malformed: want SEC-03", at(sec03) + "ID SEC-003 is malformed: want SEC-03"},
		{"ID short in a 3-digit group", edit(tst003, `<a name="tst-003"></a>**TST-003**`, `<a name="tst-03"></a>**TST-03**`), at(tst003) + "ID TST-03 is malformed: want TST-003", at(tst003) + "ID TST-03 is malformed: want TST-003"},
		{"extra cell", edit(sec01, `**SEC-01** | `, `**SEC-01** | x | `), at(sec01) + "finding row has 8 cells, want 7", at(sec01) + "finding row has 8 cells, want 7"},
		{"duplicate id", edit(tst001, `<a name="tst-001"></a>**TST-001**`, `<a name="sec-01"></a>**SEC-01**`), at(tst001) + fmt.Sprintf("SEC-01 is also defined at line %d", sec01+1), at(tst001) + fmt.Sprintf("SEC-01 is also defined at line %d", sec01+1)},
		{"wrong section", withRowsAdded(lines, find, map[string]string{"TST-001": "SEC"}), at(tst001+1) + "SEC row sits under the TST section", at(tst001+1) + "SEC row sits under the TST section"},
		{"unescaped pipe", edit(sec01, " | open | ", " | open | `a|b` "), at(sec01) + "finding row has 8 cells, want 7", at(sec01) + "finding row has 8 cells, want 7"},
		{"missing cell", edit(sec01, " | open | ", " | "), at(sec01) + "finding row has 6 cells, want 7", at(sec01) + "finding row has 6 cells, want 7"},
		{"no section count", drop(secCount), `findings-register.md: group SEC has rows but no "N findings." section count`, `group SEC has rows but no "N findings." section count`},
		{"no summary row", drop(gov), "findings-register.md: group GOV has rows but no Summary table row", "group GOV has rows but no Summary table row"},
		{"summary row cells", strings.Join(govShort, "\n"), at(gov) + "group GOV row has 10 cells, header has 11", at(gov) + "table row has 10 cells, header has 11"},
		{"no total row", drop(total), "findings-register.md: Summary table has no **Total** row", "counter 'total' not found"},
		{"counter wording", edit(status, "- Status:", "- States:"), `findings-register.md: counter "- Status:" not found`, `counter '- Status:' not found`},
		// register_counts.py rewrites a non-number cell; docscheck reports it.
		{"summary cell not a number", edit(gov, " | 3 | ", " | three | "), at(gov) + `group GOV row findings column "three" is not a number`, ""},
	}
}

// TestRegisterRowErrorsFailWithoutStrict checks that every per-row error and
// every missing counter still fails docscheck when counter drift does not.
func TestRegisterRowErrorsFailWithoutStrict(t *testing.T) {
	for _, c := range registerErrorCases(t) {
		t.Run(c.name, func(t *testing.T) {
			got := counterFailures(c.register, false)
			for _, p := range got {
				if strings.HasPrefix(p, c.goWant) {
					return
				}
			}
			t.Fatalf("non-strict problems %q, want one with prefix %q", got, c.goWant)
		})
	}
}

// TestRealRegisterHasOnlyFindingRows: under "## Register", every table row
// other than a table's header and separator is a finding row.
func TestRealRegisterHasOnlyFindingRows(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	lines := strings.Split(register, "\n")
	_, _, problems := parseFindings(lines)
	for _, p := range problems {
		t.Error(p)
	}
	in, rows := false, 0
	for _, l := range lines {
		if strings.HasPrefix(l, "## ") {
			in = l == "## Register"
		}
		if in && strings.HasPrefix(l, "|") && !findingRowRE.MatchString(l) && !separatorRE.MatchString(l) && !strings.HasPrefix(l, "| ID | Finding |") {
			rows++
		}
	}
	if rows != 0 {
		t.Errorf("%d table rows under ## Register are neither findings nor table headers", rows)
	}
}

// withManyRows returns the register with n new rows after prev, copies of
// it with fresh IDs above its group's highest, as n PRs adding findings do.
func withManyRows(lines []string, find func(func(string) bool) int, prev string, n int) string {
	m := findingRowRE.FindStringSubmatch(lines[find(rowOf(prev))])
	group, width := m[3], len(prev)-len(m[3])-1
	next := 0
	for _, l := range lines {
		if r := findingRowRE.FindStringSubmatch(l); r != nil && r[3] == group {
			if k, _ := strconv.Atoi(strings.TrimPrefix(r[2], group+"-")); k >= next {
				next = k + 1
			}
		}
	}
	i := find(rowOf(prev))
	old := `<a name="` + strings.ToLower(prev) + `"></a>**` + prev + `**`
	rows := make([]string, n)
	for j := range rows {
		id := fmt.Sprintf("%s-%0*d", group, width, next+j)
		rows[j] = strings.Replace(lines[i], old, `<a name="`+strings.ToLower(id)+`"></a>**`+id+`**`, 1)
	}
	edited := append(append(append([]string(nil), lines[:i+1]...), rows...), lines[i+1:]...)
	return strings.Join(edited, "\n")
}

// TestIDWidthDoesNotFlipAsAGroupGrows: the width comes from the group's
// lowest-numbered ID, so a group with more three-digit IDs (100..249) than
// two-digit ones (01..99) keeps its two-digit width, and malformed IDs still
// fail.
func TestIDWidthDoesNotFlipAsAGroupGrows(t *testing.T) {
	var ids []rowID
	add := func(group, digits string) { ids = append(ids, rowID{len(ids) + 1, group, digits}) }
	for n := 1; n <= 249; n++ {
		add("CKP", fmt.Sprintf("%02d", n))
	}
	for n := 1; n <= 150; n++ {
		add("TST", fmt.Sprintf("%03d", n))
	}
	if p := idWidthProblems(ids); len(p) != 0 {
		t.Fatalf("CKP-01..CKP-249 and TST-001..TST-150: problems %q, want none", p)
	}
	add("CKP", "003")
	add("CKP", "7")
	add("TST", "03")
	add("TST", "0151")
	got := strings.Join(idWidthProblems(ids), "\n")
	for _, w := range []string{"ID CKP-003 is malformed: want CKP-03", "ID CKP-7 is malformed: want CKP-07", "ID TST-03 is malformed: want TST-003", "ID TST-0151 is malformed: want TST-151"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
	if n := strings.Count(got, "\n") + 1; n != 4 {
		t.Errorf("%d problems, want 4:\n%s", n, got)
	}

	// The same on the real register: 150 more three-digit CKP rows outnumber
	// CKP-01..CKP-99 and must not make them malformed.
	lines, find := registerLines(t)
	grown := withManyRows(lines, find, "CKP-01", 150)
	if p := counterFailures(grown, false); len(p) != 0 {
		t.Fatalf("register with 150 more CKP rows: non-strict problems %q, want none", p)
	}
}

// TestRegisterCountsScriptAgrees runs scripts/ci/register_counts.py on the
// real register and on edited copies, and checks that the counters it writes
// are exactly the ones this package computes (strict check passes), that
// --check agrees with the strict check, and that --fix is idempotent.
func TestRegisterCountsScriptAgrees(t *testing.T) {
	py := python3(t, "python3 not found; the Go and Python counters are compared where it is installed")
	script := filepath.Join(repoRoot, "scripts", "ci", "register_counts.py")
	run := func(args ...string) (int, string) {
		cmd := exec.Command(py, append([]string{"-I", "-B", script}, args...)...)
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		} else if err != nil {
			t.Fatalf("run %v: %v", args, err)
		}
		return 0, string(out)
	}
	lines, find := registerLines(t)
	real := strings.Join(lines, "\n")
	sec01 := find(rowOf("SEC-01"))
	changed := append([]string(nil), lines...)
	changed[sec01] = strings.Replace(lines[sec01], " | open | ", " | fixed · review | ", 1)
	inputs := map[string]string{
		"real":        real,
		"added rows":  withRowsAdded(lines, find, map[string]string{"SEC-01": "SEC", "GOV-01": "GOV", "TST-001": "TST"}),
		"status":      strings.Join(changed, "\n"),
		"grown group": withManyRows(lines, find, "CKP-01", 150),
		"missing key": regexp.MustCompile(`(?m)^(- Status:.*?) · accepted-risk-proposed: \*\*\d+\*\*`).ReplaceAllString(real, "$1"),
	}
	if inputs["missing key"] == real {
		t.Fatal("the Status line has no accepted-risk-proposed count to drop")
	}
	dir := t.TempDir()
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			f := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".md")
			if err := os.WriteFile(f, []byte(in), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out := run("--check", "--file", f)
			if wantCode := map[bool]int{true: 0, false: 1}[len(counterFailures(in, true)) == 0]; code != wantCode {
				t.Fatalf("--check exit %d, want %d (Go strict failures: %q); output:\n%s", code, wantCode, counterFailures(in, true), out)
			}
			if code, out := run("--fix", "--file", f, "--stamp", "0123abcd"); code != 0 {
				t.Fatalf("--fix exit %d:\n%s", code, out)
			}
			fixed, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if p := counterFailures(string(fixed), true); len(p) != 0 {
				t.Fatalf("after --fix the Go strict check fails: %q", p)
			}
			if n := strings.Count(string(fixed), "\n"); n != strings.Count(in, "\n") {
				t.Fatalf("--fix changed the line count from %d to %d", strings.Count(in, "\n"), n)
			}
			stale := len(counterFailures(in, true)) != 0
			if changed := string(fixed) != in; changed != stale {
				t.Fatalf("--fix changed the file = %v, want %v (counters stale)", changed, stale)
			}
			if stamped := strings.Contains(string(fixed), "rows at `0123abcd`"); stamped != stale {
				t.Fatalf("stamp rewritten = %v, want %v (only when a count changes)", stamped, stale)
			}
			if code, out := run("--check", "--file", f); code != 0 {
				t.Fatalf("--check after --fix exit %d:\n%s", code, out)
			}
			if code, out := run("--fix", "--file", f, "--stamp", "4567cdef"); code != 0 {
				t.Fatalf("second --fix exit %d:\n%s", code, out)
			}
			again, _ := os.ReadFile(f)
			if string(again) != string(fixed) {
				t.Fatal("second --fix changed the file; --fix is not idempotent")
			}
		})
	}

	for _, c := range registerErrorCases(t) {
		if c.pyWant == "" {
			continue
		}
		t.Run("refuses "+c.name, func(t *testing.T) {
			f := filepath.Join(dir, "bad-"+strings.ReplaceAll(c.name, " ", "-")+".md")
			if err := os.WriteFile(f, []byte(c.register), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"--check", "--file", f}, {"--fix", "--file", f, "--stamp", "0123abcd"}} {
				code, out := run(args...)
				if code != 1 || !strings.Contains(out, c.pyWant) || !strings.Contains(out, "nothing written") {
					t.Fatalf("%v: exit %d, want 1 with %q and \"nothing written\"; output:\n%s", args[0], code, c.pyWant, out)
				}
				if got, _ := os.ReadFile(f); string(got) != c.register {
					t.Fatalf("%v wrote a register it refused", args[0])
				}
			}
		})
	}
}

// counterFixture is a small register whose counters were counted by hand, an
// oracle independent of both checkCounters and register_counts.py (which
// mirror each other, so a shared miscount would pass every comparison).
// "~" stands for a backquote. Rows: AAA-1 security high open·review, AAA-2
// reliability low accepted-risk·review, BBB-1 security blocker fixed·review,
// BBB-2 test-infra medium fixed (with a reference), BBB-3 security low
// needs-lab-evidence, CCC-1 reliability medium accepted-risk-proposed; DDD has
// a Summary row and no rows. AAA states its count in the heading.
const counterFixture = `# Register fixture

## Summary

- Severity (proposed): blocker: **%s** · high: **%s** · medium: **%s** · low: **%s**
- Status: open: **%s** · needs-lab-evidence: **%s** · accepted-risk: **%s** · fixed: **%s**%s
- Category: security: **%s** · reliability: **%s** · operability: **%s**%s
- Found by review and fixed: **%s**. Found by review and not yet fixed: **%s**.

| Group | Findings | blocker | high | medium | low | open | needs-lab-evidence | accepted-risk-proposed | accepted-risk | fixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
%s
%s
%s
%s
%s

The counts above are generated from the rows at ~%s~ by ~python3 scripts/ci/register_counts.py --fix~; rows added since then are not counted yet.

## Findings fixed during review

**%s** register entries were found by a review pass and fixed before or at
merge. Another %s review-found entries are still open.

## Register

| ID | Finding | Category | Severity — rationale | Status | Evidence | Owner |
|---|---|---|---|---|---|---|

### AAA — Alpha (%s)

| ID | Finding | Category | Severity — rationale | Status | Evidence | Owner |
|---|---|---|---|---|---|---|
| <a name="aaa-1"></a>**AAA-1** | a | security | high — r | open · review | e | o |
| <a name="aaa-2"></a>**AAA-2** | a, with ~x \| y~ | reliability | low — r | accepted-risk · review | e | o |

### BBB — Beta

%s.

| ID | Finding | Category | Severity — rationale | Status | Evidence | Owner |
|---|---|---|---|---|---|---|
| <a name="bbb-1"></a>**BBB-1** | b | security | blocker — r | fixed · review | e | o |
| <a name="bbb-2"></a>**BBB-2** | b | test-infra | medium: r | fixed (#12, reviewed) | e | o |
| <a name="bbb-3"></a>**BBB-3** | b | security | low — r | needs-lab-evidence | e | o |

### CCC — Gamma

%s.

| ID | Finding | Category | Severity — rationale | Status | Evidence | Owner |
|---|---|---|---|---|---|---|
| <a name="ccc-1"></a>**CCC-1** | c | reliability | medium — r | accepted-risk-proposed | e | o |
`

func fixtureRegister(args ...string) string {
	a := make([]any, len(args))
	for i, s := range args {
		a[i] = s
	}
	return strings.ReplaceAll(fmt.Sprintf(counterFixture, a...), "~", "`")
}

// TestRegisterCountersHandCountedFixture checks both counters against the
// hand count: the Go strict check passes on the hand-counted fixture and
// fails on a stale one, and register_counts.py --fix turns the stale one into
// the hand-counted one byte for byte. It covers a status with no count on the
// Status line, a category missing from the Category line, a group with no
// rows, a heading count, a singular "1 finding." and accepted-risk review rows
// counting as not yet fixed.
func TestRegisterCountersHandCountedFixture(t *testing.T) {
	want := fixtureRegister(
		"1", "1", "2", "2",
		"1", "1", "1", "2", " · accepted-risk-proposed: **1**",
		"3", "2", "0", " · test-infra: **1**",
		"1", "2",
		"| [AAA](#aaa--alpha) Alpha | 2 | 0 | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 |",
		"| [BBB](#bbb--beta) Beta | 3 | 1 | 0 | 1 | 1 | 0 | 1 | 0 | 0 | 2 |",
		"| [CCC](#ccc--gamma) Gamma | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 1 | 0 | 0 |",
		"| [DDD](#ddd--delta) Delta | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| **Total** | **6** | **1** | **1** | **2** | **2** | **1** | **1** | **1** | **1** | **2** |",
		"0123abcd",
		"1", "2",
		"2 findings", "3 findings", "1 finding",
	)
	stale := fixtureRegister(
		"9", "9", "9", "9",
		"9", "9", "9", "9", "",
		"9", "9", "9", "",
		"9", "9",
		"| [AAA](#aaa--alpha) Alpha | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 |",
		"| [BBB](#bbb--beta) Beta | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 |",
		"| [CCC](#ccc--gamma) Gamma | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 |",
		"| [DDD](#ddd--delta) Delta | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 | 9 |",
		"| **Total** | **9** | **9** | **9** | **9** | **9** | **9** | **9** | **9** | **9** | **9** |",
		"0000000",
		"9", "9",
		"9 findings", "9 findings", "9 findings",
	)
	if p := counterFailures(want, true); len(p) != 0 {
		t.Fatalf("Go strict check disagrees with the hand count: %q", p)
	}
	if p := counterFailures(stale, false); len(p) != 0 {
		t.Fatalf("stale fixture: non-strict problems %q, want none", p)
	}
	// Every counter on the stale fixture is wrong: 4 severity + 5 status +
	// 4 category (test-infra missing) + 2 found-by-review + 4 group rows x 10
	// columns + 10 Total columns + 3 sections + 2 review-section counts.
	if got, n := counterFailures(stale, true), 4+5+4+2+4*10+10+3+2; len(got) != n {
		t.Errorf("stale fixture: %d strict failures, want %d:\n%s", len(got), n, strings.Join(got, "\n"))
	}

	py := python3(t, "python3 not found; register_counts.py is checked against the hand count where it is installed")
	f := filepath.Join(t.TempDir(), "fixture.md")
	if err := os.WriteFile(f, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-B", filepath.Join(repoRoot, "scripts", "ci", "register_counts.py"), "--fix", "--file", f, "--stamp", "0123abcd")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("register_counts.py --fix: %v\n%s", err, out)
	}
	got, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(want, "\n")
		for i := 0; i < len(gl) && i < len(wl); i++ {
			if gl[i] != wl[i] {
				t.Errorf("line %d:\n got %q\nwant %q", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("register_counts.py --fix differs from the hand count (%d lines, want %d)", len(gl), len(wl))
	}
}
