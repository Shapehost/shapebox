//go:build linux

package nodeteardown

import "testing"

// Exercise the real T3 encoder and apply fixture. This is projection
// compatibility only. The observation here is derived from the receipt.
func TestRetainedChainApplyCompatibility(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	result, err := f.apply()
	if err != nil || result.Status != StatusApplied || result.Receipt == nil {
		t.Fatal(result.Status, err)
	}
	r := *result.Receipt
	raw, err := EncodeReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	o := retainedObservation{Journals: []retainedJournal{{f.planSHA, f.planBytes, raw}}, Anchors: r.Anchors, Targets: map[string]Identity{}}
	for _, a := range r.Archived {
		o.Targets[a.To] = a.Identity
	}
	if !retainedChainMatches(f.plan.Host, []retainedPin{{f.planSHA, FileSHA256(raw)}}, o) {
		t.Fatal("incompatible with completed lab archive")
	}
}
