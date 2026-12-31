package docscheck

import (
	"encoding/csv"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Completion ledgers preserve baseline statuses. Only the set of finding IDs
// needs to track the live register as new rows are added.
func TestCompletionLedgers(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	missing := map[string]bool{}
	for line := range strings.SplitSeq(register, "\n") {
		if m := findingRowRE.FindStringSubmatch(line); m != nil {
			missing[m[2]] = true
		}
	}

	assignments := map[string]string{}
	for _, name := range []string{"assignments.csv", "integrations.csv"} {
		for _, row := range completionRows(t, name, "assignment") {
			id := row["assignment"]
			if strings.TrimSpace(id) == "" {
				t.Errorf("%s: empty assignment ID", name)
				continue
			}
			if first, ok := assignments[id]; ok {
				t.Errorf("%s: duplicate assignment %q first defined in %s", name, id, first)
			}
			assignments[id] = name
		}
	}

	for name, key := range map[string]string{"milestones.csv": "task", "findings.csv": "finding"} {
		for _, row := range completionRows(t, name, key, "primary", "review") {
			id := row[key]
			for _, column := range []string{"primary", "review"} {
				if assignments[row[column]] == "" {
					t.Errorf("%s: %s has unknown %s assignment %q", name, id, column, row[column])
				}
			}
			if key == "finding" {
				if !missing[id] {
					t.Errorf("%s: duplicate or unregistered finding %q", name, id)
				}
				delete(missing, id)
			}
		}
	}
	for id := range missing {
		t.Errorf("findings.csv: missing register finding %s", id)
	}
}

// Keep status and line numbers as historical fields. The task identity,
// acceptance clause and evidence path must still be traceable today.
func TestCompletionMilestones(t *testing.T) {
	tracker, ok := readRepoFile("docs/implementation-tracker.md")
	if !ok {
		t.Fatal("cannot read implementation tracker")
	}
	task := regexp.MustCompile(`^\| (M[0-9]+-[0-9]+) \| (.*?) \|\s*([^\s|]*)`)
	states := map[string]int{}
	expected := map[string]string{}
	for line := range strings.SplitSeq(tracker, "\n") {
		if m := task.FindStringSubmatch(line); m != nil {
			// A pipe in the status text can hide the rest of the evidence in GitHub's table.
			if n := len(splitRow(line)); n != 3 {
				t.Errorf("%s: tracker row has %d cells, want 3 (escape literal pipes)", m[1], n)
			}
			if _, found := expected[m[1]]; found {
				t.Errorf("duplicate tracker task %s", m[1])
			}
			expected[m[1]] = strings.TrimSpace(m[2])
			switch m[3] {
			case "DONE", "IN_PROGRESS", "TODO", "BLOCKED", "IN_REVIEW", "DEFERRED":
				states[m[3]]++
			default:
				t.Errorf("%s: unknown task state %q", m[1], m[3])
			}
		}
	}
	// The planning CSV freezes the baseline. Count current states from the
	// tracker before matching and removing its rows below.
	plan, ok := readRepoFile("docs/plans/completion/README.md")
	if !ok {
		t.Fatal("missing completion plan")
	}
	summary := fmt.Sprintf("| Required tasks | %d total, %d done, %d in progress, %d TODO",
		len(expected), states["DONE"], states["IN_PROGRESS"], states["TODO"])
	for _, state := range []string{"BLOCKED", "IN_REVIEW", "DEFERRED"} {
		if n := states[state]; n > 0 {
			summary += fmt.Sprintf(", %d %s", n, state)
		}
	}
	if !strings.Contains(plan, summary+" |") {
		t.Errorf("refresh completion README from the live tracker, expected %q", summary)
	}
	commit := regexp.MustCompile(`^[a-f0-9]{40}$`)
	for _, row := range completionRows(t, "milestones.csv", "task", "acceptance_from_tracker", "candidate_commit", "evidence", "disposition") {
		id := row["task"]
		if text, found := expected[id]; !found || text != strings.TrimSpace(row["acceptance_from_tracker"]) {
			t.Errorf("%s: duplicate, unknown or changed acceptance clause", id)
		}
		delete(expected, id)
		if pin := row["candidate_commit"]; pin != "" && !commit.MatchString(pin) {
			t.Errorf("%s: expected a full commit or an empty candidate for unpinned evidence", id)
		}
		if strings.TrimSpace(row["disposition"]) == "" {
			t.Errorf("%s: missing evidence scope", id)
		}
		if err := checkMilestoneEvidence(row["evidence"], readRepoFile); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	for id := range expected {
		t.Errorf("milestones.csv missing %s", id)
	}
}

func checkMilestoneEvidence(evidence string, read func(string) (string, bool)) error {
	file, frag, linked := strings.Cut(evidence, "#")
	target := path.Join("docs/plans/completion", file)
	if file == "" || path.IsAbs(file) || !strings.HasPrefix(target, "docs/") {
		return fmt.Errorf("invalid evidence path %q", file)
	}
	text, ok := read(target)
	if !ok {
		return fmt.Errorf("unreadable evidence %s", target)
	}
	if linked {
		if frag == "" {
			return fmt.Errorf("empty evidence fragment in %s", evidence)
		}
		if n := markdownAnchorTargets(text, htmlAnchorCounts(text), frag); n != 1 {
			return fmt.Errorf("evidence %s has %d anchor targets, expected one", evidence, n)
		}
	}
	return nil
}

func TestMilestoneEvidence(t *testing.T) {
	const report = "## `Local` replay!\n## Local replay\n<a id=\"manual\"></a>\n" +
		"```md\n## Example\n<a name=\"sample\"></a>\n```\n" +
		"## Duplicate\n<a name=\"duplicate\"></a>\n"
	read := func(file string) (string, bool) {
		return report, file == "docs/reports/run.md"
	}
	for _, tc := range []struct {
		file  string
		valid bool
	}{
		{"run.md", true}, {"run.md#local-replay", true}, {"run.md#local-replay-1", true},
		{"run.md#manual", true}, {"missing.md", false}, {"run.md#", false},
		{"run.md#renamed", false}, {"run.md#example", false}, {"run.md#sample", false},
		{"run.md#duplicate", false}, {"run.md#local-replay-2", false},
	} {
		if err := checkMilestoneEvidence("../../reports/"+tc.file, read); (err == nil) != tc.valid {
			t.Errorf("%s: valid=%t, got error %v", tc.file, tc.valid, err)
		}
	}
}

func completionRows(t *testing.T, name string, columns ...string) []map[string]string {
	t.Helper()
	data, ok := readRepoFile("docs/plans/completion/" + name)
	if !ok {
		t.Fatalf("cannot read %s", name)
	}
	records, err := csv.NewReader(strings.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(records) < 2 {
		t.Fatalf("%s: expected header and data rows", name)
	}
	for _, column := range columns {
		if !slices.Contains(records[0], column) {
			t.Fatalf("%s: missing column %q", name, column)
		}
	}
	var rows []map[string]string
	for _, record := range records[1:] {
		row := map[string]string{}
		for i, column := range records[0] {
			row[column] = record[i]
		}
		rows = append(rows, row)
	}
	return rows
}

// The CSV statuses are historical. Recount live rows for the coordinator's
// summary and apply the same strict-mode convention as the register.
func TestCompletionFindingSummary(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatal("missing register")
	}
	plan, ok := readRepoFile("docs/plans/completion/README.md")
	if !ok {
		t.Fatal("missing completion plan")
	}
	rows, _, problems := parseFindings(strings.Split(register, "\n"))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	all, action := tally{}, tally{}
	var blockers, accepted, acceptedIDs []string
	for _, row := range rows {
		all.add(row)
		switch row.status {
		case "open", "needs-lab-evidence", "accepted-risk-proposed":
			action.add(row)
			if row.severity == "blocker" {
				blockers = append(blockers, row.id)
			}
		case "accepted-risk":
			acceptedIDs = append(acceptedIDs, row.id)
			accepted = append(accepted, fmt.Sprintf("[%s](findings-register.md#%s)", row.id, strings.ToLower(row.id)))
		}
	}
	report := t.Logf
	if os.Getenv(strictCountsEnv) == "1" {
		report = t.Errorf
	}
	for _, expected := range []string{
		fmt.Sprintf("| Findings requiring action | %d open, %d needing lab proof, %d proposed exception", all["open"], all["needs-lab-evidence"], all["accepted-risk-proposed"]),
		fmt.Sprintf("| Other findings | %d fixed and %d accepted risks", all["fixed"], all["accepted-risk"]),
		fmt.Sprintf("Of the %d actionable findings, %d have proposed blocker severity, %d high, %d medium and %d low.", action["findings"], action["blocker"], action["high"], action["medium"], action["low"]),
	} {
		if !strings.Contains(plan, expected) {
			report("refresh completion README from the live register, expected %q", expected)
		}
	}

	// Equal totals can hide a missing decision if another ID is repeated.
	packet, ok := readRepoFile("docs/security/reviewer-packet.md")
	if !ok {
		t.Fatal("missing reviewer packet")
	}
	beyond, ok := readRepoFile("docs/plans/completion/beyond-beta.md")
	if !ok {
		t.Fatal("missing docs/plans/completion/beyond-beta.md")
	}
	const riskHeader = "| Findings | Scope or trigger |"
	if strings.Count(beyond, "\n"+riskHeader) != 1 {
		t.Fatal("beyond-beta.md: expected exactly one S43 accepted risk table headed by " + riskHeader)
	}
	for _, index := range []struct {
		text, header string
		column       int
		want         []string
		report       func(string, ...any)
	}{
		{plan, "| Proposed blockers still requiring action |", 0, blockers, report},
		{packet, "| Group (brief) | Rows |", 1, accepted, report},
		{beyond, riskHeader, 0, acceptedIDs, t.Errorf},
	} {
		pending := map[string]bool{}
		for _, id := range index.want {
			pending[id] = true
		}
		for _, id := range completionIndex(index.text, index.header, index.column) {
			if !pending[id] {
				index.report("%q: duplicate or unexpected entry %s", index.header, id)
			}
			delete(pending, id)
		}
		for id := range pending {
			index.report("%q: missing %s", index.header, id)
		}
	}
}

func completionIndex(text, header string, column int) []string {
	var ids []string
	_, rest, found := strings.Cut(text, "\n"+header)
	if !found {
		return nil
	}
	_, rows, _ := strings.Cut(rest, "\n")
	for line := range strings.SplitSeq(rows, "\n") {
		if !strings.HasPrefix(line, "|") {
			break
		}
		if separatorRE.MatchString(line) {
			continue
		}
		cells := splitRow(line)
		if len(cells) <= column {
			return nil
		}
		ids = append(ids, strings.Split(cells[column], ", ")...)
	}
	return ids
}
