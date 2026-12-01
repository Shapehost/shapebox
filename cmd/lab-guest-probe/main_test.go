package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRefusalIsOneJSONLineAndExit2(t *testing.T) {
	for _, args := range [][]string{nil, {"flood"}, {"arp", "--op", "1"}, {"udp", "--dst", "1.1.1.1:53", "--size", "1", "--rate", "99999", "--duration", "1s"}} {
		f, e := os.CreateTemp(t.TempDir(), "out")
		if e != nil {
			t.Fatal(e)
		}
		if code := run(args, f); code != 2 {
			t.Fatalf("%q: exit %d", args, code)
		}
		b, _ := os.ReadFile(f.Name())
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		var r report
		if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &r) != nil || r.Probe != "lab-guest-probe" || !strings.HasPrefix(r.Error, "refused: ") || r.Sent != 0 {
			t.Fatalf("%q: %s", args, b)
		}
	}
}
