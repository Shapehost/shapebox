//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"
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

func TestINS01JournalClaimWatch(t *testing.T) {
	for _, loss := range []string{"claim", "receipt", "forward"} {
		t.Run(loss, func(t *testing.T) {
			forward, revoke := context.WithTimeout(t.Context(), time.Minute)
			defer revoke()
			receipt, finish := context.WithTimeout(t.Context(), 25*time.Second)
			defer finish()
			w := &ins01JournalWatch{receipt: receipt, forward: forward}
			prepared := context.WithValue(forward, ins01JournalKey{}, w)
			foreign, cancel := context.WithCancel(context.WithValue(forward, ins01JournalKey{}, new(ins01JournalWatch)))
			defer cancel()
			end, _ := forward.Deadline()
			short, stop := context.WithDeadline(prepared, end.Add(-time.Millisecond))
			defer stop()
			if w.accepts(nil) || w.accepts(receipt) || w.accepts(forward) || w.accepts(prepared) ||
				w.accepts(foreign) || w.accepts(short) || w.bound != nil {
				t.Fatal("bound a foreign or unscoped context")
			}
			child, abort := context.WithCancel(prepared)
			defer abort()
			sibling, closeOther := context.WithCancel(prepared)
			defer closeOther()
			if !w.accepts(child) || w.bound != child || w.accepts(sibling) ||
				w.accepts(context.WithValue(child, ins01JournalKey{}, w)) || !w.accepts(child) {
				t.Fatal("claim context changed across callbacks")
			}
			switch loss {
			case "claim":
				abort()
			case "receipt":
				finish()
			case "forward":
				revoke()
			}
			if w.accepts(child) || w.accepts(sibling) {
				t.Fatal("accepted a claim after cancellation")
			}
		})
	}
}
