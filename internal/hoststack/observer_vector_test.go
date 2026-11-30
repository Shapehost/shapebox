package hoststack

import (
	"strings"
	"testing"
)

// The CKP-22 drill observer (scripts/lab/ckp22_lab02/ckp22-observe.sh)
// recomputes Stack.SHA256 in Python to derive the guard decision
// independently of the node agent. scripts/lab/test_ckp22_lab02_observe.py
// holds these same vectors; if the encoding here changes, both tests must
// change together.
func TestStackSHA256EqualsTheDrillObserverVectors(t *testing.T) {
	for _, v := range []struct{ kernel, want string }{
		{"6.8.0-88-generic #89-Ubuntu SMP PREEMPT_DYNAMIC Sat Oct 11 01:02:03 UTC 2025", "def3adf47eaf1166b9fb5050d7dc7d7054c020ef5cd5f206246bd55ab9390fc1"},
		// encoding/json's HTML-safe escapes, a quote and a backslash.
		{`k <a> & "b" \ c`, "4a5508f4ab5027b9a420b2408570c12d41d3b9c8dd9e727e07b83da697e4b2d3"},
		// U+2028 and U+2029 are escaped; other non-ASCII is raw UTF-8.
		{"x\u2028y\u2029z \u00e9", "2519e2b7cdcb1fcb9913465461cc7f492d37f69db5d6b67a8e13a26e7c556b34"},
	} {
		s := Stack{Version: 1, Architecture: "amd64", HostIDSHA256: strings.Repeat("a", 64), Kernel: v.kernel,
			CPUFingerprintSHA256: strings.Repeat("b", 64),
			FirecrackerSHA256:    "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
			JailerSHA256:         "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33"}
		if got := s.SHA256(); got != v.want {
			t.Errorf("kernel %q: SHA256 %s, observer vector %s", v.kernel, got, v.want)
		}
	}
}
