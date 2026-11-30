package guestprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The rows of "Pins of the LW6 guest probe" in the LW6 runbook equal the
// SHA-256 of the probe's source files in this checkout. This file is not
// pinned, so pinning changes no pinned file.
const pinsDoc, pinsHeading = "docs/runbooks/lw6-hostile-guest-network.md", "## Pins of the LW6 guest probe"

var pinned = []string{"cmd/lab-guest-probe/main.go", "internal/guestprobe/frames.go", "internal/guestprobe/frames_test.go",
	"internal/guestprobe/plan.go", "internal/guestprobe/send_linux.go", "internal/guestprobe/send_other.go"}

var pinRow = regexp.MustCompile("^\\| `((?:cmd|internal)/[^`]+)`[^|]*\\| `([0-9a-f]{64})` \\|$")

func pinRows(text string) (map[string]string, error) {
	i := strings.Index(text, "\n"+pinsHeading+"\n")
	if i < 0 || strings.Count(text, "\n"+pinsHeading+"\n") != 1 {
		return nil, os.ErrNotExist
	}
	sec := text[i+1:]
	if j := strings.Index(sec, "\n## "); j >= 0 {
		sec = sec[:j]
	}
	out := map[string]string{}
	for _, line := range strings.Split(sec, "\n") {
		if !strings.HasPrefix(line, "| `cmd/") && !strings.HasPrefix(line, "| `internal/") {
			continue
		}
		m := pinRow.FindStringSubmatch(line)
		if m == nil || out[m[1]] != "" {
			return nil, os.ErrInvalid
		}
		out[m[1]] = m[2]
	}
	return out, nil
}

func checkPins(root, text string) error {
	rows, e := pinRows(text)
	if e != nil {
		return e
	}
	got := make([]string, 0, len(rows))
	for p := range rows {
		got = append(got, p)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(pinned, ",") {
		return os.ErrInvalid
	}
	for p, pin := range rows {
		b, e := os.ReadFile(filepath.Join(root, p))
		if e != nil {
			return e
		}
		s := sha256.Sum256(b)
		if hex.EncodeToString(s[:]) != pin {
			return os.ErrInvalid
		}
	}
	return nil
}

func TestPinRowsEqualTheProbeSource(t *testing.T) {
	root := filepath.Join("..", "..")
	b, e := os.ReadFile(filepath.Join(root, pinsDoc))
	if e != nil {
		t.Fatal(e)
	}
	text := string(b)
	if e = checkPins(root, text); e != nil {
		t.Fatal("pins differ from the source; review the change, then refill the rows:", e)
	}
	rows, _ := pinRows(text)
	first := pinned[0]
	line := "| `" + first + "`"
	idx := strings.Index(text, line)
	end := idx + strings.Index(text[idx:], "\n")
	row := text[idx:end]
	pin := rows[first]
	for _, bad := range []string{strings.Replace(row, pin, strings.ToUpper(pin), 1), strings.Replace(row, pin, pin[:63]+"x", 1), ""} {
		if checkPins(root, text[:idx]+bad+text[end:]) == nil {
			t.Fatalf("a bad row passed: %q", bad)
		}
	}
	if checkPins(root, text[:idx]+row+"\n"+row+text[end:]) == nil {
		t.Fatal("a duplicate row passed")
	}
	tmp := t.TempDir()
	for _, p := range pinned {
		b, _ := os.ReadFile(filepath.Join(root, p))
		os.MkdirAll(filepath.Join(tmp, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(tmp, p), b, 0o644)
	}
	if e = checkPins(tmp, text); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(filepath.Join(tmp, pinned[1]))
	b[len(b)-1] ^= 1
	os.WriteFile(filepath.Join(tmp, pinned[1]), b, 0o644)
	if checkPins(tmp, text) == nil {
		t.Fatal("a changed byte passed")
	}
}
