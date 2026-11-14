package installer

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMemoryTotalStrictBoundedParsing(t *testing.T) {
	for _, input := range []string{"", "MemAvailable: 2 kB", "MemTotal: 0 kB", "MemTotal: 1 MB", "MemTotal: 1 kb", "MemTotal: +1 kB", "MemTotal: -1 kB", "MemTotal: 1.5 kB", "MemTotal: 1 kB extra", "MemTotal: 18014398509481984 kB", "MemTotal: 18446744073709551616 kB", "MemTotal: 1 kB\nMemTotal: 2 kB", "MemTotal: 2 kB\n" + strings.Repeat("x", 65536)} {
		if n, e := parseMemoryTotal([]byte(input)); e == nil || n != 0 {
			t.Fatalf("invalid total accepted: %q: %d %v", input[:min(len(input), 80)], n, e)
		}
	}
	for _, tc := range []struct {
		input string
		want  uint64
	}{{"MemTotal: 8 kB\nMemAvailable: 3 kB\n", 8192}, {"\tMemTotal:\t1\tkB\n", 1024}, {"MemTotal: 18014398509481983 kB", 18446744073709550592}} {
		if n, e := parseMemoryTotal([]byte(tc.input)); e != nil || n != tc.want {
			t.Fatal(n, e)
		}
	}
}
func TestMemoryTotalOptionalLegacyObservation(t *testing.T) {
	for _, data := range []string{"MemAvailable: 3 kB", "MemTotal: invalid kB\nMemAvailable: 3 kB", "MemTotal: 1 kB\nMemTotal: 2 kB\nMemAvailable: 3 kB"} {
		var s Snapshot
		s.MemoryTotalBytes, _ = parseMemoryTotal([]byte(data))
		var e error
		s.MemoryAvailableBytes, e = parseMemory([]byte(data))
		if e != nil || s.MemoryAvailableBytes != 3072 || s.MemoryTotalBytes != 0 {
			t.Fatal("legacy available observation changed", s, e)
		}
		b, _ := json.Marshal(s)
		if strings.Contains(string(b), "memory_total_bytes") {
			t.Fatal("unknown total must be omitted")
		}
	}
	b, _ := json.Marshal(Snapshot{MemoryTotalBytes: 8192})
	if !strings.Contains(string(b), `"memory_total_bytes":8192`) {
		t.Fatal("total omitted")
	}
}
