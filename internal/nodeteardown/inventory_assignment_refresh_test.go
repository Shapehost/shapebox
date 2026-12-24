package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Exercise both reader types with the same independent authority and pins.
func testAssignmentRefresh(t *testing.T, name string, a inventoryAuthority, c inventoryClaims, signed inventoryExport, walks *int) (*inventoryRevalidation, func(verifiedInventory)) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	e := teardownproof.Revalidation{
		Actor: a.Actor, SecondAdmin: "second", NodeID: a.NodeID, InstallPlanSHA256: a.InstallPlanSHA256, GenerationSHA256: c.Generation.SHA256(),
		Challenge: a.Challenge, ExportSHA256: a.ExportSHA256, ApprovalSHA256: FileSHA256([]byte("approval")),
		QualificationChallengeID: a.Qualification.QualificationChallengeID, QualificationReceiptSHA256: c.QualificationReceiptSHA256,
		Snapshot: a.Snapshot, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, InventoryKey: [32]byte(a.PublicKey), Successor: a.OrdinaryAssignments,
	}
	checkpoint, err := json.Marshal(e.Successor)
	if err != nil {
		t.Fatal(err)
	}
	p := teardownproof.AssignmentPlan{
		Plan: [32]byte{1}, Signature: sha256.Sum256(signed.Signature), PlanFile: [32]byte{3}, Intent: [32]byte{4},
		Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8},
		ResponseKey: [32]byte(key.Public().(ed25519.PublicKey)), Checkpoint: sha256.Sum256(checkpoint),
	}
	if name == "plan wrong signature" {
		p.Signature[0] ^= 1
	}
	if name == "plan wrong key" {
		p.ResponseKey[0] ^= 1
	}
	pin, err := e.PlanCommitment(p)
	if err != nil {
		t.Fatal(err)
	}
	b := &assignmentPlanRefresh{plan: p, commitment: pin}
	v := &inventoryRevalidation{expected: e, key: key.Public().(ed25519.PublicKey), bound: b}
	seen := map[[32]byte]bool{}
	var first []byte
	b.fetch = func(ctx context.Context, nonce [32]byte, got teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
		if ctx.Err() != nil || got != p || seen[nonce] || len(seen) != *walks {
			t.Fatal("wrong plan or nonce order")
		}
		seen[nonce] = true
		switch {
		case name == "plan stable":
			// The initial callback may reuse the caller's buffers.
			clear(v.key)
			v.expected.Actor = ""
			*b = assignmentPlanRefresh{}
		case name == "plan replay" && *walks == 2:
			return e, first, nil
		case name == "plan different graph" && *walks == 1:
			got.Graph[0] ^= 1
		}
		msg, err := e.PlanMessage(got, nonce)
		if name == "plan plain reply" && *walks == 2 {
			msg, err = e.Message(nonce)
		}
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, msg)
		if *walks == 0 {
			first = sig
		}
		return e, sig, nil
	}
	switch name {
	case "plan missing fetch":
		b.fetch = nil
	case "plan ambiguous":
		v.fetch = func(context.Context, [32]byte) (teardownproof.Revalidation, []byte, error) {
			t.Fatal("used unbound challenge")
			return e, nil, nil
		}
	case "plan wrong commitment":
		b.commitment[0] ^= 1
	}
	return v, func(result verifiedInventory) {
		t.Helper()
		if name == "plan stable" && (len(seen) != 3 || result.assignmentAuthority != e || result.responseKey != p.ResponseKey) {
			t.Fatal("lost authority across walks")
		}
		if *walks == 0 && len(seen) != 0 {
			t.Fatal("invalid binding reached issuer")
		}
	}
}
