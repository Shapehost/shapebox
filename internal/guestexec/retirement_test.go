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
	r := RetirementReceipt{1, 1, c.RetirementID, h, c.OwnerOperationID, 1, c.RejectThroughUnix, now}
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

func TestRetirementMarkerRequiresV2TerminalResult(t *testing.T) {
	c := commandFixture()
	h, _ := c.SHA256()
	zero := 0
	r := Result{Version: 1, RetirementVersion: 1, ExecID: c.ExecID, CommandSHA256: h, Status: "completed", ExitCode: &zero, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
	if r.ValidateFor(c) == nil {
		t.Fatal("legacy result marked collectible")
	}
	c.RequestWindowUnix = c.IssuedAt.Unix()
	r.CommandSHA256, _ = c.SHA256()
	if e := r.ValidateFor(c); e != nil {
		t.Fatal(e)
	}
	r.RetirementVersion = 2
	if r.ValidateFor(c) == nil {
		t.Fatal("unknown retirement version accepted")
	}
	r.RetirementVersion = 1
	r.Status = "unknown"
	r.ExitCode = nil
	r.ErrorCode = "transport_lost"
	if r.ValidateFor(c) == nil {
		t.Fatal("unknown result collectible")
	}

}

func TestRetirementCumulativeCounterCannotOverflowOrForgeReceipt(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	c := RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: strings.Repeat("b", 32), NodeID: "node", NodeGenerationSHA256: strings.Repeat("c", 64), Sequence: 2, RetiredBefore: 64, RejectThroughUnix: now.Unix(), Entries: []RetirementEntry{{ExecID: strings.Repeat("d", 32), CommandSHA256: strings.Repeat("e", 64), StartOperationID: strings.Repeat("f", 32), RequestWindowUnix: now.Unix(), ExpiresAt: now.Add(time.Minute), ResultSHA256: strings.Repeat("a", 64), Status: "completed"}}}
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	r := RetirementReceipt{RetiredCount: 65, Version: 1, RetirementID: c.RetirementID, CommandSHA256: h, OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix, CompletedAt: now}
	if r.ValidateFor(c) != nil {
		t.Fatal("valid frontier")
	}
	r.RetiredCount--
	if r.ValidateFor(c) == nil {
		t.Fatal("forged count")
	}
	c.RetiredBefore = 65
	changed, _ := c.SHA256()
	if changed == h {
		t.Fatal("counter not hashed")
	}
	c.RetiredBefore = 1 << 53
	if c.Validate() == nil {
		t.Fatal("overflow")
	}
	c.RetiredBefore = (1 << 53) - 1
	if c.Validate() != nil {
		t.Fatal("exact safe-integer limit")
	}
	c.Sequence = 1
	if c.Validate() == nil {
		t.Fatal("initial frontier nonzero")
	}
}
