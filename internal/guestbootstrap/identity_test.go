package guestbootstrap

import (
	"encoding/base64"
	"strings"
	"testing"
)

func fixtureIdentity() RestoreIdentity {
	return RestoreIdentity{Version: 1, SnapshotID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), OperationID: strings.Repeat("c", 32), Nonce: strings.Repeat("d", 64)}
}
func TestBootAuthorityStrictCanonical(t *testing.T) {
	r := fixtureIdentity()
	args, e := r.KernelArgs()
	if e != nil {
		t.Fatal(e)
	}
	got, e := ParseKernelArgs("console=ttyS0 " + args)
	if e != nil || *got != r {
		t.Fatal(got, e)
	}
	if got, e = ParseKernelArgs("ac.boot=normal"); e != nil || got != nil {
		t.Fatal(got, e)
	}
	b, _ := r.Canonical()
	bad := base64.RawURLEncoding.EncodeToString(append(b, byte(' ')))
	for _, q := range []string{"", "ac.boot=normal ac.boot=normal", "ac.boot=normal ac.fork=x", "ac.boot=fork", args + " ac.fork=x", "ac.boot=fork ac.fork=" + bad, "ac.boot=fork ac.fork=" + strings.Repeat("a", 2049)} {
		if _, e = ParseKernelArgs(q); e == nil {
			t.Fatalf("accepted malformed authority %q", q)
		}
	}
	r.Nonce = "x"
	if _, e = r.KernelArgs(); e == nil {
		t.Fatal("accepted nonce")
	}
}
