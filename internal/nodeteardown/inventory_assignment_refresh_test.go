package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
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

func TestAssignmentPreApply(t *testing.T) {
	set, head := assignmenttest.Mixed()
	checkpoint, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	inventory := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	body := []byte("signed inventory")
	signature := ed25519.Sign(inventory, body)
	now := time.Now().Unix()
	e := teardownproof.Revalidation{
		Actor: "admin", SecondAdmin: "other", NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, GenerationSHA256: set.GenerationSHA256,
		Challenge: FileSHA256([]byte("challenge")), ExportSHA256: FileSHA256(body), ApprovalSHA256: FileSHA256([]byte("approval")),
		QualificationChallengeID: set.GenerationSHA256[:32], QualificationReceiptSHA256: FileSHA256([]byte("receipt")),
		Snapshot: 1, IssuedAt: now, ExpiresAt: now + 120, InventoryKey: [32]byte(inventory.Public().(ed25519.PublicKey)), Successor: head,
	}
	current := inventoryAuthority{
		Actor: e.Actor, PlatformAdmin: true, NodeID: e.NodeID, InstallPlanSHA256: e.InstallPlanSHA256, Snapshot: e.Snapshot,
		Challenge: e.Challenge, ExportSHA256: e.ExportSHA256, PublicKey: e.InventoryKey[:], OrdinaryAssignments: head,
		Qualification: inventoryQualification{QualificationChallengeID: e.QualificationChallengeID, ExecutionPublicKey: strings.Repeat("A", 42) + "E"},
	}
	plan := teardownproof.AssignmentPlan{
		Plan: [32]byte{1}, Signature: sha256.Sum256(signature), PlanFile: [32]byte{3}, Intent: [32]byte{4},
		Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8},
		ResponseKey: [32]byte(key.Public().(ed25519.PublicKey)), Checkpoint: sha256.Sum256(checkpoint),
	}
	pin, err := e.PlanCommitment(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fresh", "review reply", "plain reply", "preapply for review", "replay", "changed graph"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			b := &assignmentPlanRefresh{plan: plan, commitment: pin, preApply: name != "preapply for review"}
			v := inventoryRevalidation{expected: e, key: key.Public().(ed25519.PublicKey), bound: b}
			seen := map[[32]byte]bool{}
			var first []byte
			b.fetch = func(step context.Context, nonce [32]byte, got teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
				if step.Err() != nil || got != plan || nonce == [32]byte{} || seen[nonce] {
					t.Fatal("wrong plan or nonce")
				}
				seen[nonce] = true
				if name == "replay" && len(seen) == 2 {
					return e, first, nil
				}
				if name == "changed graph" {
					got.Graph[0] ^= 1
				}
				msg, err := e.PreApplyMessage(got, nonce)
				switch name {
				case "review reply":
					msg, err = e.PlanMessage(got, nonce)
				case "plain reply":
					msg, err = e.Message(nonce)
				}
				if err != nil {
					t.Fatal(err)
				}
				first = ed25519.Sign(key, msg)
				return e, first, nil
			}
			if !v.pinResponse(signature, FileSHA256(checkpoint)) {
				t.Fatal("plan binding refused")
			}
			// A later caller change cannot switch the purpose of the pinned review.
			b.preApply = !b.preApply
			for i := 1; i <= 3; i++ {
				got, err := v.refresh(ctx, current, head)
				if len(seen) != i {
					t.Fatal("missing bound exchange", i)
				}
				if name != "fresh" && !(name == "replay" && i == 1) {
					if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryAuthority{}) {
						t.Fatal("invalid reply exposed authority", i, err)
					}
					return
				}
				if err != nil || !reflect.DeepEqual(got, current) {
					t.Fatal("fresh reply refused", i, err)
				}
			}
		})
	}
}
