package docscheck

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Release format 4 (docs/design/rename-shapebox.md §4.3.2, rename slice R5, owner
// answer Q6) names the product shapebox everywhere in the archive: the archive,
// manifest, signature and companion basenames, the product and signature domain,
// bin/shapebox and sbom/shapebox.spdx.json, share/shapebox/compat.json, the SBOM
// document names and creator, and the THIRD_PARTY_NOTICES header. The code that
// builds and verifies it, and the format-4 bootstrap verifier, may not name the old
// product or CLI in any string. The pre-rename verifiers
// (scripts/release/verify-bootstrap.py, verify-bootstrap-v3.py) are historical and not
// checked; neither are tests, which build pre-rename manifests to prove they are
// refused. The systemd units and sysusers file shipped under share/ keep their names
// until the on-host rename (R8), so their entries in internal/releasebuild/build.go
// are allowed here, by exact literal.
var releaseNameDirs = []string{"internal/release/", "internal/releasebuild/", "cmd/release-build/"}

// releaseNameScripts are checked as whole files.
var releaseNameScripts = []string{"scripts/release/verify-bootstrap-v4.py"}

var releaseNameAllowed = map[string]map[string]bool{
	"internal/releasebuild/build.go": {
		"packaging/systemd/agents-cloud-control-plane.service":        true,
		"share/systemd/agents-cloud-control-plane.service":            true,
		"packaging/systemd/agents-cloud-control-plane-backup.service": true,
		"share/systemd/agents-cloud-control-plane-backup.service":     true,
		"packaging/systemd/agents-cloud-control-plane-backup.timer":   true,
		"share/systemd/agents-cloud-control-plane-backup.timer":       true,
		"packaging/sysusers.d/agents-cloud-control-plane.conf":        true,
		"share/sysusers.d/agents-cloud-control-plane.conf":            true,
	},
}

var releaseNameRE = regexp.MustCompile(`(?i)agents[-_ ]?cloud|\bvmctl\b`)

func checkReleaseNames(lits []formatLiteral, scripts map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lits {
		in := false
		for _, d := range releaseNameDirs {
			in = in || strings.HasPrefix(l.file, d)
		}
		switch {
		case !in || !releaseNameRE.MatchString(l.value):
		case releaseNameAllowed[l.file][l.value]:
			seen[l.file+"\x00"+l.value] = true
		default:
			out = append(out, l.file+":"+strconv.Itoa(l.line)+": "+strconv.Quote(l.value)+" names the pre-rename product or CLI; release format 4 is shapebox (bin/shapebox, share/shapebox/)")
		}
	}
	for file, values := range releaseNameAllowed {
		for v := range values {
			if !seen[file+"\x00"+v] {
				out = append(out, file+": allowed literal "+strconv.Quote(v)+" is gone; remove it from releaseNameAllowed")
			}
		}
	}
	for _, file := range releaseNameScripts {
		text, ok := scripts[file]
		if !ok {
			out = append(out, file+": missing")
			continue
		}
		for i, line := range strings.Split(text, "\n") {
			if releaseNameRE.MatchString(line) {
				out = append(out, file+":"+strconv.Itoa(i+1)+": names the pre-rename product or CLI")
			}
		}
	}
	sort.Strings(out)
	return out
}

func readReleaseNameScripts(t *testing.T) map[string]string {
	t.Helper()
	scripts := map[string]string{}
	for _, file := range releaseNameScripts {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		scripts[file] = string(b)
	}
	return scripts
}

func TestReleaseFormatNamesAreShapebox(t *testing.T) {
	lits, _, _ := scanGoSource(t, repoRoot)
	if p := checkReleaseNames(lits, readReleaseNameScripts(t)); len(p) != 0 {
		t.Fatalf("pre-rename names in the format-4 release code:\n%s", strings.Join(p, "\n"))
	}
}

// TestReleaseNameGuardRefuses runs the guard over planted literals and scripts.
func TestReleaseNameGuardRefuses(t *testing.T) {
	base := func(extra ...formatLiteral) []formatLiteral {
		lits := []formatLiteral{{"shapebox", "internal/release/manifest.go", 1}}
		for file, values := range releaseNameAllowed {
			for v := range values {
				lits = append(lits, formatLiteral{v, file, 2})
			}
		}
		return append(lits, extra...)
	}
	good := map[string]string{"scripts/release/verify-bootstrap-v4.py": "PRODUCT = 'shapebox'\nCOMPANION = 'bin/shapebox'\n"}
	if p := checkReleaseNames(base(
		formatLiteral{"agents-cloud", "internal/m5purge/plan.go", 3},
		formatLiteral{"bin/vmctl", "cmd/shapebox/user.go", 3},
		formatLiteral{"vmctlx", "internal/release/x.go", 3},
	), good); len(p) != 0 {
		t.Fatalf("an allowed, out-of-scope or non-word literal was refused: %v", p)
	}
	for name, c := range map[string]struct {
		lits    []formatLiteral
		scripts map[string]string
		want    string
	}{
		"product":           {base(formatLiteral{"agents-cloud", "internal/release/manifest.go", 3}), good, "pre-rename product"},
		"domain":            {base(formatLiteral{"agents-cloud/release-manifest/v1\x00", "internal/release/manifest.go", 3}), good, "pre-rename product"},
		"compat path":       {base(formatLiteral{"share/agents-cloud/compat.json", "internal/release/compat.go", 3}), good, "pre-rename product"},
		"archive base":      {base(formatLiteral{"agents-cloud-", "internal/releasebuild/build.go", 3}), good, "pre-rename product"},
		"companion":         {base(formatLiteral{".vmctl", "internal/releasebuild/build.go", 3}), good, "pre-rename product"},
		"binary":            {base(formatLiteral{"vmctl", "internal/releasebuild/build.go", 3}), good, "pre-rename product"},
		"SBOM creator":      {base(formatLiteral{"Tool: agents-cloud-release-build", "internal/releasebuild/sbom.go", 3}), good, "pre-rename product"},
		"notices":           {base(formatLiteral{"THIRD-PARTY NOTICES for Agents Cloud %s", "internal/releasebuild/notices.go", 3}), good, "pre-rename product"},
		"flag help":         {base(formatLiteral{"the pinned agents_cloud verifier", "cmd/release-build/main.go", 3}), good, "pre-rename product"},
		"allowed elsewhere": {base(formatLiteral{"share/systemd/agents-cloud-control-plane.service", "internal/release/x.go", 3}), good, "pre-rename product"},
		"stale allowlist":   {[]formatLiteral{{"shapebox", "internal/release/manifest.go", 1}}, good, "is gone"},
		"script product":    {base(), map[string]string{"scripts/release/verify-bootstrap-v4.py": "PRODUCT = 'agents-cloud'\n"}, "verify-bootstrap-v4.py:1: names"},
		"script companion":  {base(), map[string]string{"scripts/release/verify-bootstrap-v4.py": "x\nCOMPANION = 'bin/vmctl'\n"}, "verify-bootstrap-v4.py:2: names"},
		"script missing":    {base(), map[string]string{}, "verify-bootstrap-v4.py: missing"},
	} {
		if p := checkReleaseNames(c.lits, c.scripts); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
