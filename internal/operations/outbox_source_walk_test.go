package operations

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
func outboxGit(root string, args ...string) *exec.Cmd {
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

// Follow internal/docscheck's repository walk for these two trees only.
// Ignored lab copies and agent checkouts can contain stale outbox readers.
// Keep tracked files, new nonignored files and all source in archives.
func walkOutboxSource(root string, visit fs.WalkDirFunc) error {
	if _, err := os.Lstat(filepath.Join(root, ".git")); os.IsNotExist(err) {
		return filepath.WalkDir(root, visit)
	} else if err != nil {
		return err
	}
	trees := []string{"output", ".claude/worktrees"}
	args := []string{"ls-files", "-z", "--cached", "--others", "--exclude-standard", "--"}
	out, err := outboxGit(root, append(args, trees...)...).Output()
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

func TestOutboxSourceSelection(t *testing.T) {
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
	write(".gitignore", "/output/\n/.claude/worktrees/old/\n/internal/output/\n")
	const tracked = "output/run with spaces/tracked.go"
	const ignored = "output/run with spaces/copy.go"
	const old = ".claude/worktrees/old/reader.sql"
	const added = ".claude/worktrees/new/reader.py"
	const nested = "internal/output/current.sh"
	for _, name := range []string{tracked, ignored, old, added, nested} {
		write(name, "SELECT * FROM outbox_events")
	}
	check := func(archive bool) {
		t.Helper()
		seen := map[string]bool{}
		err := walkOutboxSource(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == ".git" {
				return filepath.SkipDir
			}
			rel, err := filepath.Rel(root, path)
			seen[filepath.ToSlash(rel)] = true
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !seen[tracked] || !seen[added] || !seen[nested] || seen[ignored] != archive || seen[old] != archive {
			t.Fatalf("archive=%t, selected %v", archive, seen)
		}
	}
	check(true)
	if _, err := exec.LookPath("git"); err != nil {
		t.Log("archive verified, checkout fixture needs git")
		return
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "unrelated"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "unrelated"))
	metadata := filepath.Join(t.TempDir(), "metadata")
	for _, args := range [][]string{{"init", "-q", "--separate-git-dir=" + metadata}, {"add", "-f", tracked}} {
		if out, err := outboxGit(root, args...).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	check(false)
}
