package docscheck

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	registerPath    = "../../docs/security/findings-register.md"
	threatModelPath = "../../docs/security/threat-model.md"
)

// citationRE matches `docs/security/threat-model.md:N` or `:N-M`, followed by
// any bare continuations such as ", `:203`" (which may wrap onto the next line).
var (
	citationRE     = regexp.MustCompile("`(?:docs/security/)?threat-model\\.md:(\\d+(?:-\\d+)?)`((?:\\s*,\\s*`:\\d+(?:-\\d+)?`)*)")
	continuationRE = regexp.MustCompile("`:(\\d+(?:-\\d+)?)`")
)

// checkCitations returns one message per citation in register that points past
// the end of threatModel or at a blank line, and the number of citations seen.
func checkCitations(register, threatModel string) (problems []string, seen int) {
	lines := strings.Split(strings.TrimSuffix(threatModel, "\n"), "\n")
	for _, m := range citationRE.FindAllStringSubmatchIndex(register, -1) {
		at := 1 + strings.Count(register[:m[0]], "\n")
		specs := []string{register[m[2]:m[3]]}
		for _, c := range continuationRE.FindAllStringSubmatch(register[m[4]:m[5]], -1) {
			specs = append(specs, c[1])
		}
		for _, spec := range specs {
			seen++
			first, last := spec, spec
			if i := strings.IndexByte(spec, '-'); i >= 0 {
				first, last = spec[:i], spec[i+1:]
			}
			a, _ := strconv.Atoi(first)
			b, _ := strconv.Atoi(last)
			where := fmt.Sprintf("findings-register.md:%d cites threat-model.md:%s", at, spec)
			switch {
			case a < 1 || b < a:
				problems = append(problems, where+": invalid line range")
			case b > len(lines):
				problems = append(problems, fmt.Sprintf("%s: past the end of the file (%d lines)", where, len(lines)))
			case strings.TrimSpace(lines[a-1]) == "":
				problems = append(problems, fmt.Sprintf("%s: line %d is blank", where, a))
			case strings.TrimSpace(lines[b-1]) == "":
				problems = append(problems, fmt.Sprintf("%s: line %d is blank", where, b))
			}
		}
	}
	return problems, seen
}

func TestRegisterThreatModelCitations(t *testing.T) {
	register, err := os.ReadFile(registerPath)
	if err != nil {
		t.Fatal(err)
	}
	threatModel, err := os.ReadFile(threatModelPath)
	if err != nil {
		t.Fatal(err)
	}
	problems, seen := checkCitations(string(register), string(threatModel))
	if seen < 40 {
		t.Fatalf("found only %d threat-model citations in the register; has the citation format changed?", seen)
	}
	for _, p := range problems {
		t.Error(p + " — re-map the citation to the line holding the text the row names")
	}
}

func TestCheckCitationsFindsBadTargets(t *testing.T) {
	threat := "# T\n\nitem one\nitem two\n"
	register := strings.Join([]string{
		"ok `docs/security/threat-model.md:3`; range `docs/security/threat-model.md:3-4`",
		"blank `docs/security/threat-model.md:2`",
		"past `threat-model.md:5`",
		"wrapped `docs/security/threat-model.md:1`,",
		"  `:2`)",
		"bad range `docs/security/threat-model.md:4-3`",
	}, "\n")
	problems, seen := checkCitations(register, threat)
	if seen != 7 {
		t.Fatalf("seen %d citations, want 7", seen)
	}
	want := []string{
		"findings-register.md:2 cites threat-model.md:2: line 2 is blank",
		"findings-register.md:3 cites threat-model.md:5: past the end of the file (4 lines)",
		"findings-register.md:4 cites threat-model.md:2: line 2 is blank",
		"findings-register.md:6 cites threat-model.md:4-3: invalid line range",
	}
	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
}
