package teardownproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedPlanMessage(t *testing.T) {
	digest := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest, GenerationSHA256: other, Seq: 2, Hash: [32]byte{1}}
	r := PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: digest, GenerationSHA256: other,
		Challenge: digest, ExportSHA256: other, ApprovalSHA256: digest, QualificationChallengeID: digest[:32], QualificationReceiptSHA256: other,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{20}, Successor: anchor}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := PairedPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4}, Complete: [32]byte{5},
		DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte(public)}
	nonce := [32]byte{9}
	observation, err := r.Message(nonce)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("shapebox/teardown-paired-plan/v1\x00")
	for i := byte(1); i <= 8; i++ {
		field := [32]byte{i}
		want = append(want, field[:]...)
	}
	want = append(want, public...)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	storage := append([]byte("shapebox/teardown-paired-commitment/v1\x00"), want[len("shapebox/teardown-paired-plan/v1\x00"):]...)
	commitment, err := r.PlanCommitment(p)
	if err != nil || commitment != sha256.Sum256(append(storage, raw...)) {
		t.Fatal("wrong record commitment", err)
	}
	want = append(want, observation...)
	msg, err := r.PlanMessage(p, nonce)
	if err != nil || !bytes.Equal(msg, want) {
		t.Fatal("wrong paired plan signing bytes", err)
	}
	sig := ed25519.Sign(private, msg)
	if ed25519.Verify(public, observation, sig) || ed25519.Verify(public, msg, ed25519.Sign(private, observation)) {
		t.Fatal("accepted signature from another domain")
	}
	refuse := func(obs PairedRevalidation, plan PairedPlan, challenge [32]byte) {
		t.Helper()
		if raw, err := obs.PlanMessage(plan, challenge); err == nil || raw != nil {
			t.Fatal("invalid binding emitted signing bytes")
		}
	}
	noReplay := func(obs PairedRevalidation, plan PairedPlan, challenge [32]byte) {
		t.Helper()
		raw, err := obs.PlanMessage(plan, challenge)
		if err != nil || ed25519.Verify(public, raw, sig) {
			t.Fatal("expected a distinct valid message", err)
		}
	}
	refuse(r, p, [32]byte{})
	noReplay(r, p, [32]byte{10})
	changed := r
	changed.SecondAdmin = r.Actor
	refuse(changed, p, nonce)
	if got, err := changed.PlanCommitment(p); err == nil || got != [32]byte{} {
		t.Fatal("invalid authority commitment")
	}
	changed.SecondAdmin = "third"
	noReplay(changed, p, nonce)
	changed = r
	changed.Successor.Hash[1]++
	noReplay(changed, p, nonce)
	shared := p
	shared.ResponseKey = r.InventoryKey
	refuse(r, shared, nonce)

	c := p
	for name, field := range map[string]*[32]byte{
		"plan": &c.Plan, "signature": &c.Signature, "install plan": &c.PlanFile,
		"intent": &c.Intent, "complete": &c.Complete, "DATA": &c.DataIdentity,
		"request": &c.Request, "graph": &c.Graph, "response key": &c.ResponseKey,
	} {
		t.Run(name, func(t *testing.T) {
			c = p
			field[31] ^= 1
			if got, err := r.PlanCommitment(c); err != nil || got == commitment {
				t.Fatal("commitment lost field", name)
			}
			raw, err := r.PlanMessage(c, nonce)
			if err != nil || ed25519.Verify(public, raw, sig) {
				t.Fatal("changed pin did not produce distinct signing bytes", err)
			}
			*field = [32]byte{}
			if raw, err := r.PlanMessage(c, nonce); err == nil || raw != nil {
				t.Fatal("accepted zero pin")
			}
		})
	}
}
