package docscheck

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A test launched by a hook may inherit the caller's GIT_DIR or index.
// Keep both the read and the disposable fixture tied to their own root.
func repoGit(root string, args ...string) *exec.Cmd {
	// Container CI explicitly trusts the runner-owned checkout via global
	// safe.directory. Keep that trust policy, but never let personal ignore
	// patterns silently remove nonignored files from the guards.
	cmd := exec.Command("git", append([]string{"-C", root, "-c", "core.excludesFile=" + os.DevNull}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
	for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	return cmd
}

// Local lab and browser output and agent worktrees can hold complete
// historical checkouts and private drill data. Use the same Git selection
// as scripts/ci/doc_citations.py only in these trees, keeping tracked
// exports and nonignored additions. An archive has no index and is scanned
// in full. All other paths retain the individual guard's normal rules.
func walkRepo(root string, visit fs.WalkDirFunc) error {
	if _, err := os.Lstat(filepath.Join(root, ".git")); os.IsNotExist(err) {
		return filepath.WalkDir(root, visit)
	} else if err != nil {
		return err
	}
	trees := []string{"output", ".claude/worktrees", ".playwright-cli"}
	args := []string{"ls-files", "-z", "--cached", "--others", "--exclude-standard", "--"}
	out, err := repoGit(root, append(args, trees...)...).Output()
	if err != nil {
		return err
	}
	include := make(map[string]bool)
	for _, name := range strings.Split(string(out), "\x00") {
		for name != "" && name != "." && !include[name] {
			include[name] = true
			name = filepath.ToSlash(filepath.Dir(name))
		}
	}
	return filepath.WalkDir(root, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !include[name] {
			for _, tree := range trees {
				if name == tree || strings.HasPrefix(name, tree+"/") {
					if entry.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
		}
		return visit(p, entry, nil)
	})
}

func TestRepoWalkKeepsTrackedOutputAndSource(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(".gitignore", "/output/\n/.claude/worktrees/\n")
	write("output/run/reviewed.md", "")
	write("output/run/private-copy.md", "")
	write(".claude/worktrees/old/doc.md", "")
	write(".claude/worktrees/old/tracked.md", "")
	write(".playwright-cli/with spaces/evidence.md", "")
	write("docs/output/new.md", "")
	write(".playwright-cli/nonignored.md", "")
	scan := func() map[string]bool {
		t.Helper()
		got := map[string]bool{}
		err := walkRepo(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() && e.Name() == ".git" {
				return filepath.SkipDir
			}
			got[e.Name()] = true
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := scan(); !got["private-copy.md"] || !got["doc.md"] {
		t.Fatal("archive was filtered", got)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Log("archive verified, Git checkout cases require git")
		return
	}
	// A linked checkout has a .git file rather than a directory.
	metadata := filepath.Join(t.TempDir(), "metadata")
	for _, args := range [][]string{{"init", "-q", "--separate-git-dir=" + metadata}, {"add", "-f", "output/run/reviewed.md", ".claude/worktrees/old/tracked.md", ".playwright-cli/with spaces/evidence.md"}} {
		if out, err := repoGit(root, args...).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	if got := scan(); !got["reviewed.md"] || !got["new.md"] || !got["nonignored.md"] || !got["evidence.md"] || !got["tracked.md"] || got["private-copy.md"] || got["doc.md"] {
		t.Fatal(got)
	}
}

func TestRepoGitRespectsExplicitCheckoutTrust(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := repoGit(root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	// CI runs git as root in a runner-owned checkout. Use Git's own
	// ownership check without needing a privileged chown in the fixture.
	list := func() ([]byte, error) {
		cmd := repoGit(root, "ls-files", "--cached", "--others", "--exclude-standard", "--", "output")
		cmd.Env = append(cmd.Env, "GIT_TEST_ASSUME_DIFFERENT_OWNER=1")
		return cmd.CombinedOutput()
	}
	if _, err := list(); err == nil {
		t.Skip("git does not simulate foreign ownership")
	}
	if err := os.Mkdir(filepath.Join(root, "output"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "output", "added.md"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ignore := filepath.Join(home, "ignore")
	if err := os.WriteFile(ignore, []byte("*.md\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := "[safe]\n\tdirectory = " + root + "\n[core]\n\texcludesFile = " + ignore + "\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := list(); err != nil || string(out) != "output/added.md\n" {
		t.Fatalf("explicitly trusted checkout: %v %s", err, out)
	}
}
