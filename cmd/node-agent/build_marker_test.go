package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// TestHelperBuildMarkerIsLinked builds node-agent twice with the release
// flags and target (internal/releasebuild/build.go): once as is and once with
// build_marker.go deleted through a build overlay, which is REV_S's package.
// It fails if the marker is removed, becomes dead code, or changes anything
// in the binary beyond the marker's own symbols.
func TestHelperBuildMarkerIsLinked(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	dir := t.TempDir()
	src, err := filepath.Abs("build_marker.go")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("build marker file missing: %v", err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {src: ""}})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
	build := func(out string, extra ...string) []byte {
		t.Helper()
		args := append([]string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-buildid="}, extra...)
		args = append(args, "-o", out, ".")
		c := exec.Command(goBin, args...)
		c.Env = env
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	withPath, withoutPath := filepath.Join(dir, "node-agent-b"), filepath.Join(dir, "node-agent-a")
	with := build(withPath)
	without := build(withoutPath, "-overlay="+overlayPath)

	marker := []byte(helperBuildMarker)
	if !bytes.Contains(with, marker) {
		t.Fatal("node-agent does not contain the build marker: it was dropped as dead code")
	}
	if bytes.Contains(without, marker) {
		t.Fatal("node-agent without build_marker.go still contains the marker")
	}
	if sha256.Sum256(with) == sha256.Sum256(without) {
		t.Fatal("node-agent is byte-identical with and without the build marker")
	}

	symbols := func(path string) map[string]bool {
		t.Helper()
		c := exec.Command(goBin, "tool", "nm", path)
		c.Env = env
		b, err := c.Output()
		if err != nil {
			t.Fatalf("go tool nm %s: %v", path, err)
		}
		set := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			// "address kind name"; addresses shift with the added bytes, so
			// compare kind and name only.
			f := strings.Fields(line)
			if len(f) < 3 {
				continue
			}
			set[strings.Join(f[1:], " ")] = true
		}
		return set
	}
	sb, sa := symbols(withPath), symbols(withoutPath)
	var added, removed []string
	for s := range sb {
		if !sa[s] {
			added = append(added, s)
		}
	}
	for s := range sa {
		if !sb[s] {
			removed = append(removed, s)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	// main had no package initialization before the marker, so it also
	// gains its init task.
	wantAdded := []string{"D main..inittask", "D main.helperBuildMarker", "T main.init.0"}
	if strings.Join(added, "\n") != strings.Join(wantAdded, "\n") || len(removed) != 0 {
		t.Fatalf("symbol difference is not exactly the build marker:\nadded %q\nremoved %q\nwant added %q, removed none", added, removed, wantAdded)
	}
}
