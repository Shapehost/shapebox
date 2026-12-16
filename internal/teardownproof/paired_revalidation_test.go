package teardownproof

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedRevalidationMessage(t *testing.T) {
	digest := strings.Repeat("b", 64)
	other := strings.Repeat("c", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest, GenerationSHA256: other, Seq: 2, Hash: [32]byte{1}}
	r := PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: digest, GenerationSHA256: other,
		Challenge: digest, ExportSHA256: other, ApprovalSHA256: digest, QualificationChallengeID: digest[:32], QualificationReceiptSHA256: other,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2}, Successor: anchor}
	nonce := [32]byte{1}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("shapebox/teardown-paired-revalidation/v1\x00"), nonce[:]...)
	msg, err := r.Message(nonce)
	if err != nil || !bytes.Equal(msg, append(want, raw...)) || bytes.Contains(msg, []byte("AssignmentsSHA256")) {
		t.Fatal("wrong paired signing domain, nonce or payload", err)
	}
	if next, err := r.Message([32]byte{2}); err != nil || bytes.Equal(msg, next) {
		t.Fatal("nonce did not change message", err)
	}
	if raw, err := r.Message([32]byte{}); err == nil || raw != nil {
		t.Fatal("accepted zero nonce")
	}
	last := r
	last.Successor.Seq = 16384
	last.ExpiresAt = last.IssuedAt + 1
	if next, err := last.Message(nonce); err != nil || bytes.Equal(msg, next) {
		t.Fatal("rejected last permitted audit event or shortest window", err)
	}
	for name, change := range map[string]func(*PairedRevalidation){
		"actor":              func(c *PairedRevalidation) { c.Actor = "" },
		"second":             func(c *PairedRevalidation) { c.SecondAdmin = "wrong actor" },
		"same admin":         func(c *PairedRevalidation) { c.SecondAdmin = c.Actor },
		"node":               func(c *PairedRevalidation) { c.NodeID = "other" },
		"plan":               func(c *PairedRevalidation) { c.InstallPlanSHA256 = other },
		"generation":         func(c *PairedRevalidation) { c.GenerationSHA256 = digest },
		"invalid node":       func(c *PairedRevalidation) { c.NodeID, c.Successor.NodeID = "", "" },
		"invalid plan":       func(c *PairedRevalidation) { c.InstallPlanSHA256, c.Successor.InstallPlanSHA256 = "", "" },
		"invalid generation": func(c *PairedRevalidation) { c.GenerationSHA256, c.Successor.GenerationSHA256 = "", "" },
		"qualification":      func(c *PairedRevalidation) { c.QualificationChallengeID = digest },
		"receipt":            func(c *PairedRevalidation) { c.QualificationReceiptSHA256 = "" },
		"inventory":          func(c *PairedRevalidation) { c.ExportSHA256 = "" },
		"approval":           func(c *PairedRevalidation) { c.ApprovalSHA256 = "" },
		"challenge":          func(c *PairedRevalidation) { c.Challenge = "" },
		"key":                func(c *PairedRevalidation) { c.InventoryKey = [32]byte{} },
		"revision":           func(c *PairedRevalidation) { c.Snapshot = 0 },
		"issued":             func(c *PairedRevalidation) { c.IssuedAt, c.ExpiresAt = 0, 1 },
		"empty window":       func(c *PairedRevalidation) { c.ExpiresAt = c.IssuedAt },
		"long window":        func(c *PairedRevalidation) { c.ExpiresAt++ },
		"no predecessor":     func(c *PairedRevalidation) { c.Successor.Seq = 1 },
		"over limit":         func(c *PairedRevalidation) { c.Successor.Seq = 16385 },
		"missing hash":       func(c *PairedRevalidation) { c.Successor.Hash = [32]byte{} },
	} {
		c := r
		change(&c)
		if raw, err := c.Message(nonce); err == nil || raw != nil {
			t.Errorf("accepted changed %s", name)
		}
	}
}
