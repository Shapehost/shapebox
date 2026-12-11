package serviceinstall

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestUnitBinaryOpenat2MatchesBinaries checks unitBinaryOpenat2 against the
// linked binaries (INS-42): a binary listed false must link no openat2 symbol,
// so a unit that keeps RestrictSUIDSGID=yes for it does not start failing with
// ENOSYS once it does; a binary listed true must link one. It builds the listed
// commands for linux in one go build and reads their symbols with go tool nm.
// A raw syscall number would carry no symbol, so it also refuses SYS_OPENAT2
// outside x/sys in the repository's non-test sources.
func TestUnitBinaryOpenat2MatchesBinaries(t *testing.T) {
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, e := os.Stat(gobin); e != nil {
		if gobin, e = exec.LookPath("go"); e != nil {
			t.Skip("go toolchain unavailable: cannot build the unit binaries to read their symbols")
		}
	}
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..")
	dir := t.TempDir()
	args := []string{"build", "-o", dir + string(os.PathSeparator)}
	for binary := range unitBinaryOpenat2 {
		args = append(args, "./cmd/"+binary)
	}
	build := exec.Command(gobin, args...)
	build.Dir = repo
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("go %v: %v\n%s", args, e, b)
	}
	for binary, uses := range unitBinaryOpenat2 {
		b, e := exec.Command(gobin, "tool", "nm", filepath.Join(dir, binary)).Output()
		if e != nil {
			t.Fatal(binary, e)
		}
		var symbols []string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(strings.ToLower(line), "openat2") {
				symbols = append(symbols, strings.TrimSpace(line))
			}
		}
		if (len(symbols) > 0) != uses {
			t.Errorf("%s: unitBinaryOpenat2 says %v, linked openat2 symbols %q; if it now uses openat2, drop RestrictSUIDSGID= from its unit (INS-42)", binary, uses, symbols)
		}
		t.Logf("%s: openat2 symbols %q", binary, symbols)
	}
	e := filepath.WalkDir(repo, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() && path != repo && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if strings.Contains(string(b), "SYS_OPENAT2") {
			t.Errorf("%s calls openat2 by syscall number, which the symbol check cannot see", path)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
