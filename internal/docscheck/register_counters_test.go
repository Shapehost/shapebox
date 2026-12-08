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
const strictCountsEnv = "AGENTS_CLOUD_REGISTER_COUNTS_STRICT"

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
		f := finding{line: at, group: m[3], category: cells[2]}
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
// usual width, the most common digit count in the group (2, or 3 for TST
// today; the smaller on a tie): SEC-01, TST-003, CKP-114. Taking the most
// common width means one typo (SEC-1) cannot redefine it.
func idWidthProblems(ids []rowID) []string {
	counts := map[string]map[int]int{}
	for _, r := range ids {
		if counts[r.group] == nil {
			counts[r.group] = map[int]int{}
		}
		counts[r.group][len(r.digits)]++
	}
	usual := map[string]int{}
	for g, c := range counts {
		best := 0
		for w, n := range c {
			if best == 0 || n > c[best] || (n == c[best] && w < best) {
				best = w
			}
		}
		usual[g] = best
	}
	var problems []string
	for _, r := range ids {
		n, _ := strconv.Atoi(r.digits)
		if want := fmt.Sprintf("%0*d", usual[r.group], n); r.digits != want {
			problems = append(problems, fmt.Sprintf("findings-register.md:%d: ID %s-%s is malformed: want %s-%s (%d-digit IDs, as the other %s rows)", r.line, r.group, r.digits, r.group, want, usual[r.group], r.group))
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
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("register counters lag the rows and python3 is not on PATH to refresh a copy")
	}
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

// badRow is a register with one row error and the message prefix both
// TestRegisterCounters and register_counts.py must report for it.
type badRow struct {
	name, register, want string
}

// badRows edits one row of the real register per case. Each error must fail
// without strict mode: a row that stops parsing as a finding would otherwise
// drop out of every count, and --fix would write the smaller counts.
func badRows(t *testing.T) []badRow {
	lines, find := registerLines(t)
	sec01 := find(rowOf("SEC-01"))
	sec03 := find(rowOf("SEC-03"))
	tst003 := find(rowOf("TST-003"))
	tst001 := find(rowOf("TST-001"))
	edit := func(i int, from, to string) string {
		e := append([]string(nil), lines...)
		if !strings.Contains(e[i], from) {
			t.Fatalf("line %d has no %q", i+1, from)
		}
		e[i] = strings.Replace(e[i], from, to, 1)
		return strings.Join(e, "\n")
	}
	notRow := func(i int) string {
		return fmt.Sprintf("findings-register.md:%d: table row is not a finding row", i+1)
	}
	return []badRow{
		{"unknown category", edit(sec01, " | security | ", " | secruity | "), fmt.Sprintf("findings-register.md:%d: category \"secruity\" is not one of", sec01+1)},
		{"unknown severity", edit(sec01, " | blocker — ", " | critical — "), fmt.Sprintf("findings-register.md:%d: severity \"critical\" is not one of", sec01+1)},
		{"unknown status", edit(sec01, " | open | ", " | closed | "), fmt.Sprintf("findings-register.md:%d: status \"closed\" does not start with one of", sec01+1)},
		{"anchor", edit(sec01, `<a name="sec-01">`, `<a name="sec-1">`), fmt.Sprintf("findings-register.md:%d: anchor \"sec-1\" is not \"sec-01\"", sec01+1)},
		{"anchor dropped", edit(sec01, `<a name="sec-01"></a>**SEC-01**`, `**SEC-01**`), notRow(sec01)},
		{"anchor and bold dropped", edit(sec01, `<a name="sec-01"></a>**SEC-01**`, `SEC-01`), notRow(sec01)},
		{"ID with a space", edit(sec01, `**SEC-01**`, `**SEC 01**`), notRow(sec01)},
		{"ID lower case", edit(sec01, `**SEC-01**`, `**sec-01**`), notRow(sec01)},
		{"ID short", edit(sec03, `<a name="sec-03"></a>**SEC-03**`, `<a name="sec-3"></a>**SEC-3**`), fmt.Sprintf("findings-register.md:%d: ID SEC-3 is malformed: want SEC-03", sec03+1)},
		{"ID long", edit(sec03, `<a name="sec-03"></a>**SEC-03**`, `<a name="sec-003"></a>**SEC-003**`), fmt.Sprintf("findings-register.md:%d: ID SEC-003 is malformed: want SEC-03", sec03+1)},
		{"ID short in a 3-digit group", edit(tst003, `<a name="tst-003"></a>**TST-003**`, `<a name="tst-03"></a>**TST-03**`), fmt.Sprintf("findings-register.md:%d: ID TST-03 is malformed: want TST-003", tst003+1)},
		{"extra cell", edit(sec01, `**SEC-01** | `, `**SEC-01** | x | `), fmt.Sprintf("findings-register.md:%d: finding row has 8 cells, want 7", sec01+1)},
		{"missing cell", edit(sec01, " | security | ", " | "), fmt.Sprintf("findings-register.md:%d: finding row has 6 cells, want 7", sec01+1)},
		{"duplicate id", edit(tst001, `<a name="tst-001"></a>**TST-001**`, `<a name="sec-01"></a>**SEC-01**`), fmt.Sprintf("findings-register.md:%d: SEC-01 is also defined at line %d", tst001+1, sec01+1)},
		{"wrong section", withRowsAdded(lines, find, map[string]string{"TST-001": "SEC"}), fmt.Sprintf("findings-register.md:%d: SEC row sits under the TST section", tst001+2)},
	}
}

func hasPrefixed(problems []string, prefix string) bool {
	for _, p := range problems {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// TestRegisterRowErrorsFailWithoutStrict checks that every per-row error
// still fails docscheck when counter drift does not.
func TestRegisterRowErrorsFailWithoutStrict(t *testing.T) {
	for _, c := range badRows(t) {
		t.Run(c.name, func(t *testing.T) {
			if got := counterFailures(c.register, false); !hasPrefixed(got, c.want) {
				t.Fatalf("non-strict problems %q, want one with prefix %q", got, c.want)
			}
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

// TestRegisterCountsScriptAgrees runs scripts/ci/register_counts.py on the
// real register and on edited copies, and checks that the counters it writes
// are exactly the ones this package computes (strict check passes), that
// --check agrees with the strict check, and that --fix is idempotent.
func TestRegisterCountsScriptAgrees(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found; the Go and Python counters are compared where it is installed")
	}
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
		"real":       real,
		"added rows": withRowsAdded(lines, find, map[string]string{"SEC-01": "SEC", "GOV-01": "GOV", "TST-001": "TST"}),
		"status":     strings.Join(changed, "\n"),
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

	for i, c := range badRows(t) {
		t.Run("bad row refused/"+c.name, func(t *testing.T) {
			f := filepath.Join(dir, fmt.Sprintf("bad-%d.md", i))
			if err := os.WriteFile(f, []byte(c.register), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"--check", "--fix"} {
				code, out := run(mode, "--file", f, "--stamp", "0123abcd")
				if code != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing written") {
					t.Fatalf("%s: exit %d, want 1 with %q; output:\n%s", mode, code, c.want, out)
				}
			}
			if got, _ := os.ReadFile(f); string(got) != c.register {
				t.Fatal("--fix wrote a register with a bad row")
			}
		})
	}
}
