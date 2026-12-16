package teardownproof

import (
	"bytes"
	"strings"
	"testing"
)

func TestRevalidationMessage(t *testing.T) {
	digest := strings.Repeat("b", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest, GenerationSHA256: digest, Seq: 2, Hash: [32]byte{1}}
	r := Revalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: digest, GenerationSHA256: digest,
		Challenge: digest, ExportSHA256: digest, ApprovalSHA256: digest, QualificationChallengeID: digest[:32], QualificationReceiptSHA256: digest,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2}, Successor: AssignmentHead{Anchor: anchor, AssignmentsSHA256: digest}}
	nonce := [32]byte{1}
	msg, err := r.Message(nonce)
	if err != nil || !bytes.HasPrefix(msg, append([]byte("shapebox/teardown-revalidation/v1\x00"), nonce[:]...)) {
		t.Fatal("invalid signing domain", err)
	}
	if raw, err := r.Message([32]byte{}); err == nil || raw != nil {
		t.Fatal("accepted zero nonce")
	}
	for name, change := range map[string]func(*Revalidation){
		"admin":         func(c *Revalidation) { c.SecondAdmin = c.Actor },
		"node":          func(c *Revalidation) { c.NodeID = "other" },
		"plan":          func(c *Revalidation) { c.InstallPlanSHA256 = strings.Repeat("c", 64) },
		"generation":    func(c *Revalidation) { c.GenerationSHA256 = strings.Repeat("c", 64) },
		"qualification": func(c *Revalidation) { c.QualificationChallengeID = digest },
		"receipt":       func(c *Revalidation) { c.QualificationReceiptSHA256 = "" },
		"inventory":     func(c *Revalidation) { c.ExportSHA256 = "" },
		"approval":      func(c *Revalidation) { c.ApprovalSHA256 = "" },
		"challenge":     func(c *Revalidation) { c.Challenge = "" },
		"key":           func(c *Revalidation) { c.InventoryKey = [32]byte{} },
		"revision":      func(c *Revalidation) { c.Snapshot = 0 },
		"window":        func(c *Revalidation) { c.ExpiresAt++ },
		"predecessor":   func(c *Revalidation) { c.Successor.Anchor.Seq = 1 },
		"checkpoint":    func(c *Revalidation) { c.Successor.AssignmentsSHA256 = "" },
	} {
		c := r
		change(&c)
		if raw, err := c.Message(nonce); err == nil || raw != nil {
			t.Errorf("accepted changed %s", name)
		}
	}
}
