package docscheck

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The user and operator CLI is the shapebox command (docs/design/rename-shapebox.md
// §4.2, rename slice R3): its usage text, the errors that tell an operator which
// command to run, and its default state directory (~/.shapebox) say so. vmctl
// stays only where it is a persisted, signed or pinned name, listed here by file
// and exact literal; the historical lab packages (§5) and scripts/ (lab tooling
// that runs pinned release binaries) are not checked.
var cliNameAllowed = map[string]map[string]bool{
	// Android install request-key domain and prefix: persisted keys must still match.
	"cmd/shapebox/user_android_actions.go": {"vmctl-android-install-v1\n": true, "vmctl-android-install-": true},
	// The host stack's recorded baseline source, a persisted identifier.
	"internal/hoststack/hoststack.go": {"vmctl-node-host-stack-sanction": true},
	// bin/vmctl, sbom/vmctl.spdx.json and the <base>.vmctl companion are signed
	// archive names until release format 4 (rename slice R5, §4.3.2).
	"internal/releasebuild/build.go": {"vmctl": true, ".vmctl": true},
}

var cliNameSkipped = []string{
	"scripts/",
	"internal/m5purge/", "internal/m3purge/", "internal/m3teardown/", "internal/d03teardown/",
	"cmd/lab-m5-", "cmd/lab-m3-", "cmd/lab-d03-teardown/",
}

var cliNameRE = regexp.MustCompile(`\bvmctl\b`)

func checkCLIName(lits []formatLiteral) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lits {
		skip := false
		for _, p := range cliNameSkipped {
			skip = skip || strings.HasPrefix(l.file, p)
		}
		at := l.file + ":" + strconv.Itoa(l.line)
		switch {
		case skip:
		case strings.Contains(l.value, ".agents-cloud-user"):
			out = append(out, at+": "+strconv.Quote(l.value)+" names the old state directory; the shapebox default is ~/.shapebox")
		case !cliNameRE.MatchString(l.value):
		case cliNameAllowed[l.file][l.value]:
			seen[l.file+"\x00"+l.value] = true
		default:
			out = append(out, at+": "+strconv.Quote(l.value)+" says vmctl; the command is shapebox (only the persisted or signed names in cliNameAllowed keep vmctl)")
		}
	}
	for file, values := range cliNameAllowed {
		for v := range values {
			if !seen[file+"\x00"+v] {
				out = append(out, file+": allowed literal "+strconv.Quote(v)+" is gone; remove it from cliNameAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestCLINameIsShapebox(t *testing.T) {
	lits, _, _ := scanGoSource(t, repoRoot)
	if p := checkCLIName(lits); len(p) != 0 {
		t.Fatalf("vmctl residue in the shapebox CLI surface:\n%s", strings.Join(p, "\n"))
	}
}

// TestCLINameGuardRefuses runs the guard over planted literals.
func TestCLINameGuardRefuses(t *testing.T) {
	base := func(extra ...formatLiteral) []formatLiteral {
		lits := []formatLiteral{{"usage: shapebox db migrate", "cmd/shapebox/db.go", 1}}
		for file, values := range cliNameAllowed {
			for v := range values {
				lits = append(lits, formatLiteral{v, file, 2})
			}
		}
		return append(lits, extra...)
	}
	if p := checkCLIName(base(
		formatLiteral{"usage: vmctl", "scripts/lab/faultclient/faultclient.go", 3},
		formatLiteral{"vmctl", "internal/m5purge/plan.go", 3},
		formatLiteral{"vmctlSH", "cmd/shapebox/x.go", 3},
	)); len(p) != 0 {
		t.Fatalf("an allowed, skipped or non-word literal was refused: %v", p)
	}
	for name, c := range map[string]struct {
		lits []formatLiteral
		want string
	}{
		"usage":             {base(formatLiteral{"usage: vmctl db migrate --config FILE", "cmd/shapebox/db.go", 3}), "says vmctl"},
		"operator error":    {base(formatLiteral{"run vmctl db migrate", "migrations/runtime_role.go", 3}), "says vmctl"},
		"allowed elsewhere": {base(formatLiteral{"vmctl", "cmd/shapebox/release.go", 3}), "says vmctl"},
		"state directory":   {base(formatLiteral{".agents-cloud-user", "cmd/shapebox/user.go", 3}), "old state directory"},
		"stale allowlist":   {[]formatLiteral{{"usage: shapebox", "cmd/shapebox/db.go", 1}}, "is gone"},
	} {
		if p := checkCLIName(c.lits); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
