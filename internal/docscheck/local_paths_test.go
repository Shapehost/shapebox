package docscheck

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The repository is public. A path on a contributor's own workstation names
// their account and their local tooling, and says nothing a reader can use, so
// tracked files do not carry one. Write the neutral form instead:
//
//	$HOME/...       a path under the home directory, in live docs and scripts
//	/Users/<user>/  the same in a dated report or evidence record
//	<checkout>/...  a path inside a checkout of this repository
//	<scratch>/...   an agent session's scratch directory
//	<worktrees>/... the local directory that holds the checkouts' worktrees
//
// A placeholder inside Markdown prose (outside a code span) is written without
// angle brackets ($HOME, $SCRATCH): a renderer drops an unknown <tag>.
//
// TestNoLocalWorkstationPaths reads every repository text file (the same walk
// as the rename guards: no .git, node_modules or private/ folder, no binary
// file) and refuses
//   - a home directory, /Users/NAME or /home/NAME, unless NAME is one of
//     localPathNeutralNames (placeholders and the fixed accounts of the guest
//     images and test fixtures);
//   - the encoded form of one, -Users-NAME-, that agent scratch directories
//     carry in their names;
//   - an agent worktree directory (.t3/worktrees);
//   - an agent scratch directory (/tmp/claude-…, also under /private).
//
// localPathAllowed lists, by file, how many matches of each class a file keeps,
// each with its reason. Those files are covered by a recorded SHA-256 (an
// evidence index.json, a runbook pin table or a source manifest), so their
// bytes cannot change without breaking the record. The count is exact: one
// more match, one fewer, or a file that left the tree fails, so the list only
// shrinks. Old commits keep the paths; this guard is about the current tree.
//
// The home pattern needs a start that is not part of a longer path or URL
// ("$ROOT/home/desktop", "example.test/home/x" are not home directories), and
// does not match a placeholder such as /Users/<user> or /Users/$USER.
//
// Known gaps. The guard reads text and does not refuse
//   - a path built from pieces ("/Users/" + name);
//   - a JSON-escaped path (\/Users\/name);
//   - a Windows home (C:\Users\name);
//   - the ~name form of a home directory;
//   - a macOS per-user temporary directory (/var/folders/…/T/claude-…);
//   - a bare account name outside a path;
//   - anything under a private/ folder, which the walk never opens.
var localPathPatterns = []struct {
	class string
	re    *regexp.Regexp
	now   string
}{
	{"home directory", regexp.MustCompile(`(?m)(?:^|[^A-Za-z0-9_.$}-])(/(?:Users|home)/([A-Za-z0-9._-]+))`), "$HOME/… (or /Users/<user>/… in a dated record)"},
	{"encoded home directory", regexp.MustCompile(`(-Users-[A-Za-z0-9._]+-)`), "<scratch>/…"},
	{"agent worktree directory", regexp.MustCompile(`(\.t3/worktrees)`), "<worktrees>/… or <checkout>/…"},
	{"agent scratch directory", regexp.MustCompile(`(/tmp/claude-)`), "<scratch>/…"},
}

// localPathNeutralNames are not people: placeholders, and the fixed accounts
// of the desktop guest image, the browser executor image and test fixtures.
var localPathNeutralNames = map[string]bool{
	"OPERATOR": true, "x": true, "o": true, "user": true,
	"desktop": true, "browser-test": true,
}

// localPathSkipped: this guard names the refused forms in its planted cases.
// A worktree's .git is a file that holds the absolute path of the main
// checkout; it is not tracked.
var localPathSkipped = map[string]bool{
	"internal/docscheck/local_paths_test.go": true,
	".git":                                   true,
}

var localPathAllowed = map[string]map[string]int{
	// Evidence files listed with their SHA-256 in the index.json beside them
	// (android-counter-fixture, m5-checkpoint-cold-recovery,
	// m5-cold-owner-lifecycle, networked-checkpoint-debugger).
	"docs/reports/evidence/android-counter-fixture/offline-build.json":                    {"home directory": 12},
	"docs/reports/evidence/m5-checkpoint-cold-recovery/native-host-helper-validation.txt": {"home directory": 1},
	"docs/reports/evidence/m5-cold-owner-lifecycle/shared-native-validation.json":         {"home directory": 2},
	"docs/reports/evidence/networked-checkpoint-debugger/debugger-attempt-1/gdb-mi.log":   {"home directory": 3},
	"docs/reports/evidence/networked-checkpoint-debugger/debugger-attempt-2/gdb-mi.log":   {"home directory": 6},
	// The M3 browser executor and its validator, pinned by the SHA-256 rows of
	// docs/runbooks/m3-loopback-origin.md; they name the Docker client of the
	// Mac they ran on.
	"scripts/lab/m3_browser_executor/executor.py":     {"home directory": 1},
	"scripts/lab/m3_browser_executor/validate.py":     {"home directory": 2},
	// The browser adapter's Playwright fallback path; its SHA-256 is in
	// m3_browser_executor/stage.py, that runbook and the evidence source
	// manifests of M1 to M5.
	"scripts/lab/snapshot_recovery_browser.mjs": {"home directory": 1},
	// The operator configuration example, pinned by the same runbook; its home
	// is the placeholder OPERATOR.
	"scripts/lab/m3_lab02_qga/operator/operator.conf.example": {"agent worktree directory": 1},
	// A dated disk survey of the lab host names another project's service
	// account, not a person, and names it again outside any path.
	"docs/reports/lab-host-docker-cleanup-and-virsh-survey-2026-11-19.md": {"home directory": 1},
}

func checkLocalPaths(files []wireFile) []string {
	var out []string
	seen := map[string]map[string]int{}
	for _, f := range files {
		if localPathSkipped[f.path] {
			continue
		}
		for _, p := range localPathPatterns {
			var lines []string
			for _, m := range p.re.FindAllSubmatchIndex(f.body, -1) {
				if len(m) >= 6 && localPathNeutralNames[string(f.body[m[4]:m[5]])] {
					continue
				}
				lines = append(lines, strconv.Itoa(1+bytes.Count(f.body[:m[2]], []byte("\n"))))
			}
			if len(lines) == 0 {
				continue
			}
			if seen[f.path] == nil {
				seen[f.path] = map[string]int{}
			}
			seen[f.path][p.class] = len(lines)
			want, ok := localPathAllowed[f.path][p.class]
			switch {
			case !ok:
				for _, line := range lines {
					out = append(out, f.path+":"+line+": a local "+p.class+"; write "+p.now)
				}
			case want != len(lines):
				out = append(out, f.path+": "+strconv.Itoa(len(lines))+" matches of a local "+p.class+" (lines "+strings.Join(lines, ", ")+"), localPathAllowed records "+strconv.Itoa(want))
			}
		}
	}
	for file, classes := range localPathAllowed {
		for class := range classes {
			if seen[file][class] == 0 {
				out = append(out, file+": allowed local "+class+" is gone; remove it from localPathAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestNoLocalWorkstationPaths(t *testing.T) {
	files := readWireFiles(t)
	if len(files) < 3000 {
		t.Fatalf("read only %d files; has the repository layout changed?", len(files))
	}
	if p := checkLocalPaths(files); len(p) != 0 {
		t.Fatalf("local workstation paths in a public repository (see the comment above localPathPatterns):\n%s", strings.Join(p, "\n"))
	}
}

// TestLocalPathGuardRefuses runs the guard over planted files.
func TestLocalPathGuardRefuses(t *testing.T) {
	samples := map[string]string{
		"home directory":           "/Users/alice/x",
		"agent worktree directory": "/Users/OPERATOR/.t3/worktrees/c",
	}
	base := func(extra ...wireFile) []wireFile {
		var files []wireFile
		for file, classes := range localPathAllowed {
			var body []string
			for class, n := range classes {
				for i := 0; i < n; i++ {
					body = append(body, samples[class])
				}
			}
			files = append(files, wireFile{file, []byte(strings.Join(body, "\n"))})
		}
		return append(files, extra...)
	}
	without := func(file string, body string) []wireFile {
		var files []wireFile
		for _, f := range base() {
			if f.path != file {
				files = append(files, f)
			}
		}
		if body != "" {
			files = append(files, wireFile{file, []byte(body)})
		}
		return files
	}
	if p := checkLocalPaths(base(
		wireFile{"docs/x.md", []byte("`$HOME/.local/share/x` `<checkout>/docs` `<scratch>/briefs/x.txt` `<worktrees>/k` ~/x")},
		wireFile{"docs/reports/x-2026-11-20.md", []byte("`/Users/<user>/Library/x` `/home/<user>` unix://$HOME/.colima/docker.sock /Users/$USER/x /Users/${name}/x /Users/%s/x")},
		// Placeholders and the fixed accounts of images and fixtures.
		wireFile{"scripts/lab/x.conf.example", []byte("/Users/OPERATOR/.local/share/x\n/Users/x/release.key")},
		wireFile{"scripts/lab/build-desktop-rootfs.sh", []byte("useradd -d /home/desktop desktop; ls /home/browser-test /home/user /home/o")},
		// A longer path or a URL is not a home directory.
		wireFile{"internal/x/x.go", []byte(`"$ROOT/home/alice" "${root}/home/alice" "https://example.test/home/alice" "/var/home/alice" "/api/Users/alice"`)},
		// Other temporary and tool directories.
		wireFile{"scripts/x.sh", []byte("/tmp/claudette /tmp/w /private/tmp/x .t3/config t3/worktrees")},
		// This guard and a worktree's .git file.
		wireFile{"internal/docscheck/local_paths_test.go", []byte("/Users/alice/x .t3/worktrees /tmp/claude-1")},
		wireFile{".git", []byte("gitdir: /Users/alice/repo/.git/worktrees/x")},
	)); len(p) != 0 {
		t.Fatalf("a neutral, skipped or allowed path was refused: %v", p)
	}
	for name, c := range map[string]struct {
		files []wireFile
		want  string
	}{
		"mac home in a doc":    {base(wireFile{"docs/x.md", []byte("log `/Users/alice/.local/share/x.log`")}), "docs/x.md:1: a local home directory"},
		"mac home in a report": {base(wireFile{"docs/reports/x-2026-11-20.md", []byte("a\nb `/Users/alice/Library/Android/sdk`")}), "docs/reports/x-2026-11-20.md:2: a local home directory"},
		"mac home in evidence": {base(wireFile{"docs/reports/evidence/x/build.json", []byte(`{"jdk": "/Users/alice/.local/share/mise"}`)}), "build.json:1: a local home directory"},
		"mac home in a script": {base(wireFile{"scripts/lab/x.py", []byte("DOCKER = '/Users/alice/.local/bin/docker'")}), "scripts/lab/x.py:1: a local home directory"},
		"mac home in Go":       {base(wireFile{"internal/x/x_test.go", []byte(`dir := "/Users/alice/tmp"`)}), "a local home directory"},
		"bare mac home":        {base(wireFile{"docs/x.md", []byte("/Users/alice")}), "a local home directory"},
		"home at line start":   {base(wireFile{"docs/x.md", []byte("a\n/home/alice/x")}), "docs/x.md:2: a local home directory"},
		"linux home":           {base(wireFile{"docs/reports/x-2026-11-20.md", []byte("| `/home/alice` 129G |")}), "a local home directory"},
		"socket url":           {base(wireFile{"docs/x.md", []byte("unix:///Users/alice/.colima/default/docker.sock")}), "a local home directory"},
		"dotted name":          {base(wireFile{"docs/x.md", []byte("`/Users/alice.b/x`")}), "a local home directory"},
		"neutral prefix only":  {base(wireFile{"docs/x.md", []byte("`/Users/xavier/x` `/home/desktop2/x`")}), "docs/x.md:1: a local home directory"},
		"worktree":             {base(wireFile{"docs/x.md", []byte("worktree `$HOME/.t3/worktrees/shapebox/k`")}), "a local agent worktree directory"},
		"worktree, neutral":    {base(wireFile{"scripts/lab/x.conf.example", []byte("/Users/OPERATOR/.t3/worktrees/shapebox/CHECKOUT")}), "a local agent worktree directory"},
		"scratch":              {base(wireFile{"docs/reports/x-2026-11-20.md", []byte("`/private/tmp/claude-501/k`")}), "a local agent scratch directory"},
		"scratch, tmp":         {base(wireFile{"scripts/x.sh", []byte("cd /tmp/claude-1000/x")}), "scripts/x.sh:1: a local agent scratch directory"},
		"encoded home":         {base(wireFile{"docs/x.md", []byte("x/-Users-alice-Projects-shapebox/y")}), "a local encoded home directory"},
		"allowed elsewhere":    {base(wireFile{"scripts/lab/m3_browser_executor/new.py", []byte("'/Users/alice/.local/bin/docker'")}), "new.py:1"},
		"allowed, one more":    {without("scripts/lab/snapshot_recovery_browser.mjs", "/Users/alice/a\n/Users/alice/b"), "2 matches of a local home directory (lines 1, 2), localPathAllowed records 1"},
		"allowed, one fewer":   {without("scripts/lab/m3_browser_executor/validate.py", "/Users/alice/a"), "1 matches of a local home directory (lines 1), localPathAllowed records 2"},
		"allowed, other class": {without("scripts/lab/snapshot_recovery_browser.mjs", "/Users/alice/a /tmp/claude-501/x"), "snapshot_recovery_browser.mjs:1: a local agent scratch directory"},
		"stale allowlist":      {without("scripts/lab/snapshot_recovery_browser.mjs", "x"), "snapshot_recovery_browser.mjs: allowed local home directory is gone"},
		"allowed file is gone": {without("scripts/lab/m3_browser_executor/executor.py", ""), "executor.py: allowed local home directory is gone"},
		"stale worktree allow": {without("scripts/lab/m3_lab02_qga/operator/operator.conf.example", "/Users/OPERATOR/x"), "allowed local agent worktree directory is gone"},
	} {
		if p := checkLocalPaths(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
