package docscheck

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	repoRoot     = "../.."
	registerPath = "docs/security/findings-register.md"
	threatModel  = "docs/security/threat-model.md"
)

// citationRE matches a backquoted `path/to/file.ext:N` or `:N-M` into a repo
// document or source file, followed by any bare continuations such as
// ", `:203`" (which may wrap onto the next line). Only these extensions are
// treated as file citations, so `127.0.0.1:18443` and similar are not.
var (
	citationRE     = regexp.MustCompile("`([A-Za-z0-9_./-]*\\.(?:md|go|py|sh|sql|yaml|yml|json|toml|txt)):(\\d+(?:-\\d+)?)`((?:\\s*,\\s*`:\\d+(?:-\\d+)?`)*)")
	continuationRE = regexp.MustCompile("`:(\\d+(?:-\\d+)?)`")
)

// resolveDirs are tried in order for a cited path. A bare `threat-model.md`
// is relative to the register's directory; most citations are repo-relative.
var resolveDirs = []string{"", "docs/security", "docs"}

// checkCitations returns one message per citation in register that names a
// file read cannot find, points past the end of that file or starts or ends
// on a blank line, plus the number of citations seen per resolved file. read
// takes a repo-relative path and reports whether the file exists.
func checkCitations(register string, read func(string) (string, bool)) (problems []string, seen map[string]int) {
	seen = map[string]int{}
	files := map[string][]string{}
	load := func(cited string) (string, []string, bool) {
		for _, dir := range resolveDirs {
			p := path.Join(dir, cited)
			if lines, ok := files[p]; ok {
				return p, lines, true
			}
			if text, ok := read(p); ok {
				files[p] = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
				return p, files[p], true
			}
		}
		return cited, nil, false
	}
	for _, m := range citationRE.FindAllStringSubmatchIndex(register, -1) {
		at := 1 + strings.Count(register[:m[0]], "\n")
		cited := register[m[2]:m[3]]
		specs := []string{register[m[4]:m[5]]}
		for _, c := range continuationRE.FindAllStringSubmatch(register[m[6]:m[7]], -1) {
			specs = append(specs, c[1])
		}
		resolved, lines, ok := load(cited)
		for _, spec := range specs {
			seen[resolved]++
			where := fmt.Sprintf("findings-register.md:%d cites %s:%s", at, cited, spec)
			if !ok {
				problems = append(problems, where+": file does not exist")
				continue
			}
			if why := checkRange(lines, spec); why != "" {
				problems = append(problems, where+": "+why)
			}
		}
	}
	return problems, seen
}

// parseRange splits a citation spec "N" or "N-M" into its first and last
// line. A malformed number parses as 0, which checkRange rejects.
func parseRange(spec string) (first, last int) {
	a, b := spec, spec
	if i := strings.IndexByte(spec, '-'); i >= 0 {
		a, b = spec[:i], spec[i+1:]
	}
	first, _ = strconv.Atoi(a)
	last, _ = strconv.Atoi(b)
	return first, last
}

// checkRange says why spec is not a usable citation into lines: an invalid
// range, past the end of the file, or starting or ending on a blank line.
// It returns "" for a good citation.
func checkRange(lines []string, spec string) string {
	a, b := parseRange(spec)
	switch {
	case a < 1 || b < a:
		return "invalid line range"
	case b > len(lines):
		return fmt.Sprintf("past the end of the file (%d lines)", len(lines))
	case strings.TrimSpace(lines[a-1]) == "":
		return fmt.Sprintf("line %d is blank", a)
	case strings.TrimSpace(lines[b-1]) == "":
		return fmt.Sprintf("line %d is blank", b)
	}
	return ""
}

func readRepoFile(p string) (string, bool) {
	b, err := os.ReadFile(path.Join(repoRoot, p))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// TestRegisterCitations checks every line citation in the findings register:
// into the threat model, the implementation tracker, runbooks, reports and
// source files alike.
func TestRegisterCitations(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	problems, seen := checkCitations(register, readRepoFile)
	total := 0
	for _, n := range seen {
		total += n
	}
	// Floors that catch a change of citation format, not exact counts.
	if seen[threatModel] < 40 {
		t.Fatalf("found only %d threat-model citations in the register; has the citation format changed?", seen[threatModel])
	}
	if seen["docs/implementation-tracker.md"] < 100 || total < 1000 {
		t.Fatalf("found only %d tracker and %d total citations in the register; has the citation format changed?", seen["docs/implementation-tracker.md"], total)
	}
	for _, p := range problems {
		t.Error(p + " — re-map the citation to the line holding the text the row names")
	}
}

func TestCheckCitationsFindsBadTargets(t *testing.T) {
	files := map[string]string{
		"docs/security/threat-model.md":  "# T\n\nitem one\nitem two\n",
		"docs/implementation-tracker.md": "# Tracker\n| M7-06 | row |\n\n",
		"internal/x/x.go":                "package x\n\nfunc F() {}\n",
	}
	read := func(p string) (string, bool) { s, ok := files[p]; return s, ok }
	register := strings.Join([]string{
		"ok `docs/security/threat-model.md:3`; range `docs/security/threat-model.md:3-4`",
		"blank `docs/security/threat-model.md:2`",
		"past `threat-model.md:5`",
		"wrapped `docs/security/threat-model.md:1`,",
		"  `:2`)",
		"bad range `docs/security/threat-model.md:4-3`",
		"tracker ok `docs/implementation-tracker.md:2`, stale `docs/implementation-tracker.md:3`",
		"source ok `internal/x/x.go:3`, stale range `internal/x/x.go:1-2`",
		"missing `internal/x/gone.go:1`; not a file `127.0.0.1:18443`",
	}, "\n")
	problems, seen := checkCitations(register, read)
	if got := seen["docs/security/threat-model.md"]; got != 7 {
		t.Fatalf("seen %d threat-model citations, want 7", got)
	}
	if seen["docs/implementation-tracker.md"] != 2 || seen["internal/x/x.go"] != 2 || seen["internal/x/gone.go"] != 1 || len(seen) != 4 {
		t.Fatalf("seen %v", seen)
	}
	want := []string{
		"findings-register.md:2 cites docs/security/threat-model.md:2: line 2 is blank",
		"findings-register.md:3 cites threat-model.md:5: past the end of the file (4 lines)",
		"findings-register.md:4 cites docs/security/threat-model.md:2: line 2 is blank",
		"findings-register.md:6 cites docs/security/threat-model.md:4-3: invalid line range",
		"findings-register.md:7 cites docs/implementation-tracker.md:3: line 3 is blank",
		"findings-register.md:8 cites internal/x/x.go:1-2: line 2 is blank",
		"findings-register.md:9 cites internal/x/gone.go:1: file does not exist",
	}
	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
}

// TestRegisterCitationsFailOnInjectedStaleCitation injects stale citations
// into a copy of the real register: one into the tracker past its end, and
// one into a source file on a blank line.
func TestRegisterCitationsFailOnInjectedStaleCitation(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	tracker, _ := readRepoFile("docs/implementation-tracker.md")
	past := strings.Count(tracker, "\n") + 5
	register += fmt.Sprintf("\n| injected | `docs/implementation-tracker.md:%d`; `internal/docscheck/register_citations_test.go:1`, `:2` |\n", past)
	at := strings.Count(register, "\n")
	problems, _ := checkCitations(register, readRepoFile)
	want := []string{
		fmt.Sprintf("findings-register.md:%d cites docs/implementation-tracker.md:%d: past the end of the file", at, past),
		fmt.Sprintf("findings-register.md:%d cites internal/docscheck/register_citations_test.go:2: line 2 is blank", at),
	}
	if len(problems) != len(want) {
		t.Fatalf("problems %q, want %q", problems, want)
	}
	for i, w := range want {
		if !strings.HasPrefix(problems[i], w) {
			t.Fatalf("problem %d = %q, want prefix %q", i, problems[i], w)
		}
	}
}
