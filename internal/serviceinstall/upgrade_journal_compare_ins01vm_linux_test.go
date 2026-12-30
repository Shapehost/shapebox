//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
)

func TestINS01JournalComparisonInputs(t *testing.T) {
	pins := make(map[[32]byte]bool)
	for range 2 {
		endpoint, err := ins01JournalEndpoint()
		if err != nil {
			t.Fatal("missing comparison fixture")
		}
		defer clear(endpoint.Identity.PrivateKey.(ed25519.PrivateKey))
		local := sha256.Sum256(endpoint.Identity.Leaf.Raw)
		if endpoint.Prepare(pins) != nil || local == endpoint.Peer || !pins[local] || !pins[endpoint.Peer] {
			t.Fatal("missing independent role pins")
		}
		for _, used := range [][32]byte{local, endpoint.Peer} {
			reserved := map[[32]byte]bool{used: true}
			if endpoint.Prepare(reserved) == nil || len(reserved) != 1 {
				t.Fatal("accepted a previously enrolled identity")
			}
		}
	}
	if len(pins) != 4 {
		t.Fatal("reused a comparison identity")
	}
}
