package docscheck

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The register's summary counters are hand-maintained. Two parallel PRs that
// make the same counter edit merge cleanly and undercount, so checkCounters
// recounts every finding row and compares each counter with the rows.

var (
	severities = []string{"blocker", "high", "medium", "low"}
	statuses   = []string{"open", "needs-lab-evidence", "accepted-risk-proposed", "accepted-risk", "fixed"}

	findingRowRE    = regexp.MustCompile(`^\| *<a name="[^"]*"></a>\*\*([A-Z]+)-\d+\*\*`)
	groupHeaderRE   = regexp.MustCompile(`^### ([A-Z]+) — .*?(?:\((\d+) findings?\))?$`)
	groupCountRE    = regexp.MustCompile(`^(\d+) findings?\.$`)
	labelledCountRE = regexp.MustCompile(`([a-z-]+): \*\*(\d+)\*\*`)
	leadingWordRE   = regexp.MustCompile(`^[a-z-]+`)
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
	for i, l := range lines {
		at := i + 1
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
		m := findingRowRE.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		where := fmt.Sprintf("findings-register.md:%d", at)
		cells := splitRow(l)
		if len(cells) != 7 {
			problems = append(problems, fmt.Sprintf("%s: finding row has %d cells, want 7 (escape a literal | as \\| even inside a code span)", where, len(cells)))
			continue
		}
		f := finding{line: at, group: m[1], category: cells[2]}
		if group != "" && f.group != group {
			problems = append(problems, fmt.Sprintf("%s: %s row sits under the %s section", where, f.group, group))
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
	return findings, stated, problems
}

// checkCounters recounts the finding rows of register and returns one message
// per summary counter that disagrees with them.
func checkCounters(register string) []string {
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
			problems = append(problems, fmt.Sprintf("findings-register.md:%d: %s says %d, rows give %d", at, what, says, rows))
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
					problems = append(problems, fmt.Sprintf("findings-register.md:%d: %s line has no %s count (rows give %d)", at, name, strings.TrimPrefix(k, "category:"), total[k]))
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
	for _, p := range checkCounters(register) {
		t.Error(p + " — recount from the finding rows")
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

// TestRegisterCountersFailOnInjectedStaleCounter edits one counter of each
// kind in a copy of the real register and expects exactly one precise message.
func TestRegisterCountersFailOnInjectedStaleCounter(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	if p := checkCounters(register); len(p) != 0 {
		t.Skipf("real register already fails: %v", p)
	}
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
			got := checkCounters(edited)
			if len(got) != 1 || got[0] != want {
				t.Fatalf("problems %q, want [%q]", got, want)
			}
		})
	}

	t.Run("row status change", func(t *testing.T) {
		// Changing one row from open to fixed without touching any counter
		// must be caught by every counter that covers it.
		i := lineOf(func(l string) bool { return strings.HasPrefix(l, `| <a name="sec-01">`) })
		edited := append([]string(nil), lines...)
		edited[i] = strings.Replace(lines[i], " | open | ", " | fixed | ", 1)
		got := strings.Join(checkCounters(strings.Join(edited, "\n")), "\n")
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
		got := checkCounters(strings.Join(edited, "\n"))
		want := fmt.Sprintf("findings-register.md:%d: finding row has 8 cells, want 7", i+1)
		for _, p := range got {
			if strings.HasPrefix(p, want) {
				return
			}
		}
		t.Fatalf("problems %q, want one with prefix %q", got, want)
	})
}
