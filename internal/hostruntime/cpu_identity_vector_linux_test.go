//go:build linux

package hostruntime

import "testing"

// The CKP-22 drill observer (scripts/lab/ckp22_lab02/ckp22-observe.sh)
// recomputes cpuIdentity in Python to derive the host stack independently of
// the helper. scripts/lab/test_ckp22_lab02_observe.py holds this same vector:
// two processors with different microcode, reordered flags, doubled spaces
// in the model name and a varying cpu MHz line, which must not count.
func TestCPUIdentityEqualsTheDrillObserverVector(t *testing.T) {
	const cpuinfo = "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R)  Gold 6230\nstepping\t: 7\nmicrocode\t: 0x5003604\ncpu MHz\t\t: 2100.000\nflags\t\t: fpu vmx sse2 avx\n\n" +
		"processor\t: 1\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R)  Gold 6230\nstepping\t: 7\nmicrocode\t: 0x5003707\ncpu MHz\t\t: 2200.000\nflags\t\t: avx sse2 fpu vmx\n\n"
	got, e := cpuIdentity([]byte(cpuinfo))
	if e != nil {
		t.Fatal(e)
	}
	if want := "68ae9cf95789eb87a49a046cb16660186e12001eaea2bb7e7cd76f4fb1369e75"; got != want {
		t.Fatalf("cpuIdentity %s, observer vector %s", got, want)
	}
}
