package guestexec

import (
	"strings"
	"testing"
	"time"
)

func TestRetirementBindingAndBounds(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	c := RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: strings.Repeat("b", 32), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("c", 64), Sequence: 1, RejectThroughUnix: now.Unix(), Entries: []RetirementEntry{{ExecID: strings.Repeat("d", 32), CommandSHA256: strings.Repeat("e", 64), StartOperationID: strings.Repeat("f", 32), RequestWindowUnix: now.Unix(), ExpiresAt: now.Add(time.Minute), ResultSHA256: strings.Repeat("a", 64), Status: "completed"}}}
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	r := RetirementReceipt{1, c.RetirementID, h, c.OwnerOperationID, 1, c.RejectThroughUnix, now}
	if r.ValidateFor(c) != nil {
		t.Fatal("receipt")
	}
	c.Sequence++
	if r.ValidateFor(c) == nil {
		t.Fatal("foreign sequence accepted")
	}
	c.Sequence--
	c.Entries = append(c.Entries, c.Entries[0])
	if c.Validate() == nil {
		t.Fatal("duplicate accepted")
	}
	c.Entries = c.Entries[:1]
	c.Entries[0].Status = "unknown"
	if c.Validate() == nil {
		t.Fatal("unknown collectible")
	}
	c.Entries[0].Status = "completed"
	c.Entries[0].RequestWindowUnix++
	if c.Validate() == nil {
		t.Fatal("entry above floor")
	}
}
