package labnetwork

import (
	"strings"
	"testing"
)

func TestNetworkSequenceBoundCoversTwelveHoursAtUnchangedRate(t *testing.T) {
	if MaxSequenceLimit < 12*60*60*4+1 {
		t.Fatal("250ms workload can exhaust before twelve hours")
	}
	if uint64(388)*MaxSequenceLimit > MaxClientLedgerBytes {
		t.Fatal("compact receipt ledger cannot hold bounded sequence")
	}
	if _, e := NewRequest(strings.Repeat("a", 32), MaxSequenceLimit, DefaultPayloadBytes); e != nil {
		t.Fatal(e)
	}
	if _, e := NewRequest(strings.Repeat("a", 32), MaxSequenceLimit+1, DefaultPayloadBytes); e == nil {
		t.Fatal("unbounded sequence accepted")
	}
}
