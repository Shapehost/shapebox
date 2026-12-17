package machines

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// A release must still read commitments written before an upgrade.
func TestCustomerPreviewCommitmentV1(t *testing.T) {
	a := customerPreviewAssignment{
		Revision: [32]byte{9}, Installation: [32]byte{1},
		Dashboard: "https://example.com", Shared: "https://shared.example.net",
		Project: strings.Repeat("b", 32), Origin: "https://apps.example.org:8443",
		Registration: "example.org", Generation: 17, Expires: time.Unix(1800000000, 123456789),
	}
	const want = "573274e5e2f535d7c405496450a3a0e216ba7e2f9d4c77b659cc0db0b95e27d8"
	binding := strings.Repeat("a", 32)
	got := a.commitment(binding)
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("v1 commitment changed: %x", got)
	}
	a.Expires = a.Expires.In(time.FixedZone("test", 7200))
	if a.commitment(binding) != got || a.commitment(strings.Repeat("c", 32)) == got {
		t.Fatal("commitment must bind the instant and reservation ID")
	}
}
