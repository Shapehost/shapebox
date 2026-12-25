package teardownproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func TestAssignmentPlanMessage(t *testing.T) {
	digest := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest, GenerationSHA256: other, Seq: 2, Hash: [32]byte{1}}
	r := Revalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: digest, GenerationSHA256: other,
		Challenge: digest, ExportSHA256: other, ApprovalSHA256: digest, QualificationChallengeID: digest[:32], QualificationReceiptSHA256: other,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{20}, Successor: AssignmentHead{Anchor: anchor, AssignmentsSHA256: digest}}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	p := AssignmentPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4}, Complete: [32]byte{5},
		DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte{9}, Checkpoint: sha256.Sum256(marshal(r.Successor))}
	nonce := [32]byte{10}
	var pins []byte
	for i := byte(1); i <= 9; i++ {
		field := [32]byte{i}
		pins = append(pins, field[:]...)
	}
	pins = append(pins, p.Checkpoint[:]...)
	raw := marshal(r)
	storage := append([]byte("shapebox/teardown-assignment-commitment/v1\x00"), pins...)
	commitment, err := r.PlanCommitment(p)
	if err != nil || commitment != sha256.Sum256(append(storage, raw...)) {
		t.Fatal("wrong assignment commitment", err)
	}
	observation := append([]byte("shapebox/teardown-revalidation/v1\x00"), nonce[:]...)
	observation = append(observation, raw...)
	if got, err := r.Message(nonce); err != nil || !bytes.Equal(got, observation) {
		t.Fatal("changed original observation format", err)
	}
	want := append([]byte("shapebox/teardown-assignment-plan/v1\x00"), pins...)
	msg, err := r.PlanMessage(p, nonce)
	if err != nil || !bytes.Equal(msg, append(want, observation...)) {
		t.Fatal("wrong assignment plan signing bytes", err)
	}
	pre, err := r.PreApplyMessage(p, nonce)
	expectedPre := append([]byte("shapebox/teardown-assignment-pre-apply/v1\x00"), pins...)
	if err != nil || !bytes.Equal(pre, append(expectedPre, observation...)) || bytes.Equal(pre, msg) {
		t.Fatal("wrong pre-apply message", err)
	}
	if got, err := r.PreApplyMessage(p, [32]byte{}); err == nil || got != nil {
		t.Fatal("empty pre-apply nonce")
	}
	if got, err := r.PlanMessage(p, [32]byte{}); err == nil || got != nil {
		t.Fatal("accepted empty nonce")
	}
	if got, err := r.PlanMessage(p, [32]byte{11}); err != nil || bytes.Equal(got, msg) {
		t.Fatal("nonce was not bound", err)
	}
	reject := func(t *testing.T, obs Revalidation, plan AssignmentPlan) {
		t.Helper()
		if got, err := obs.PreApplyMessage(plan, nonce); err == nil || got != nil {
			t.Fatal("invalid pre-apply message")
		}
		if got, err := obs.PlanMessage(plan, nonce); err == nil || got != nil {
			t.Fatal("invalid review emitted signing bytes")
		}
		if got, err := obs.PlanCommitment(plan); err == nil || got != [32]byte{} {
			t.Fatal("invalid review emitted commitment")
		}
	}
	distinct := func(t *testing.T, obs Revalidation, plan AssignmentPlan) {
		t.Helper()
		if got, err := obs.PreApplyMessage(plan, nonce); err != nil || bytes.Equal(got, pre) {
			t.Fatal("pre-apply pins not bound")
		}
		if got, err := obs.PlanMessage(plan, nonce); err != nil || bytes.Equal(got, msg) {
			t.Fatal("expected distinct signing bytes", err)
		}
		if got, err := obs.PlanCommitment(plan); err != nil || got == commitment {
			t.Fatal("expected distinct commitment", err)
		}
	}
	changed := r
	changed.SecondAdmin = r.Actor
	reject(t, changed, p)
	changed.SecondAdmin = "third"
	distinct(t, changed, p)
	shared := p
	shared.ResponseKey = r.InventoryKey
	reject(t, r, shared)
	for name, change := range map[string]func(*AssignmentHead){
		"projection": func(h *AssignmentHead) { h.AssignmentsSHA256 = other },
		"anchor":     func(h *AssignmentHead) { h.Anchor.Hash[1]++ },
	} {
		t.Run(name, func(t *testing.T) {
			next := r
			change(&next.Successor)
			reject(t, next, p)
			fresh := p
			fresh.Checkpoint = sha256.Sum256(marshal(next.Successor))
			distinct(t, next, fresh)
			reject(t, r, fresh)
		})
	}
	c := p
	for name, field := range map[string]*[32]byte{
		"plan": &c.Plan, "signature": &c.Signature, "install plan": &c.PlanFile,
		"intent": &c.Intent, "complete": &c.Complete, "DATA": &c.DataIdentity,
		"request": &c.Request, "graph": &c.Graph, "response key": &c.ResponseKey, "checkpoint": &c.Checkpoint,
	} {
		t.Run(name, func(t *testing.T) {
			c = p
			field[31] ^= 1
			if field == &c.Checkpoint {
				reject(t, r, c)
			} else {
				distinct(t, r, c)
			}
			*field = [32]byte{}
			reject(t, r, c)
		})
	}
}
