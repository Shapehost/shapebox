package teardownproof

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestAssignmentRecord(t *testing.T) {
	digest := strings.Repeat("a", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: digest, GenerationSHA256: digest, Seq: 2, Hash: [32]byte{1}}
	r := Revalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: digest, GenerationSHA256: digest,
		Challenge: digest, ExportSHA256: digest, ApprovalSHA256: digest, QualificationChallengeID: digest[:32], QualificationReceiptSHA256: digest,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{20}, Successor: AssignmentHead{Anchor: anchor, AssignmentsSHA256: digest}}
	head, err := r.checkedCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	p := AssignmentPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4}, Complete: [32]byte{5},
		DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte{9}, Checkpoint: sha256.Sum256(head)}
	commitment, err := r.PlanCommitment(p)
	if err != nil {
		t.Fatal(err)
	}
	const header = "shapebox/teardown-assignment-record/v1\x00"
	want := append([]byte(header), commitment[:]...)
	for i := byte(1); i <= 9; i++ {
		field := [32]byte{i}
		want = append(want, field[:]...)
	}
	want = append(want, p.Checkpoint[:]...)
	raw, err := r.EncodeAssignmentRecord(p)
	if err != nil || len(raw) != AssignmentRecordBytes || !bytes.Equal(raw, want) {
		t.Fatal("unexpected record format", err)
	}
	pin := sha256.Sum256(want)
	if got, err := r.DecodeAssignmentRecord(raw, pin); err != nil || got != p {
		t.Fatal("round trip", err)
	}
	reject := func(obs Revalidation, b []byte, expected [32]byte) {
		t.Helper()
		if got, err := obs.DecodeAssignmentRecord(b, expected); err == nil || got != (AssignmentPlan{}) {
			t.Fatal("invalid record returned evidence")
		}
	}
	reject(r, raw, [32]byte{})
	reject(r, raw, commitment)
	for _, b := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		reject(r, b, sha256.Sum256(b))
	}
	// Recomputing the outer digest cannot repair a changed version,
	// commitment or pin whose binding to the observation no longer matches.
	for _, offset := range []int{0, len(header) - 2, len(header)} {
		b := bytes.Clone(raw)
		b[offset] ^= 1
		reject(r, b, sha256.Sum256(b))
	}
	for offset := len(header) + sha256.Size; offset < len(raw); offset += sha256.Size {
		b := bytes.Clone(raw)
		b[offset+31] ^= 1
		reject(r, b, sha256.Sum256(b))
	}
	other := r
	other.SecondAdmin = "third"
	reject(other, raw, pin)
	other = r
	other.ExportSHA256 = strings.Repeat("b", 64)
	reject(other, raw, pin)
	other = r
	other.Successor.Anchor.Hash[1]++
	reject(other, raw, pin)

	// A valid replacement record with a fresh commitment still fails
	// against the independently retained digest of the original.
	replacement := p
	replacement.DataIdentity[31]++
	b, err := r.EncodeAssignmentRecord(replacement)
	if err != nil {
		t.Fatal(err)
	}
	reject(r, b, pin)
	for _, change := range []func(*AssignmentPlan){
		func(q *AssignmentPlan) { q.ResponseKey = r.InventoryKey },
		func(q *AssignmentPlan) { q.Checkpoint[0]++ },
		func(q *AssignmentPlan) { q.Graph = [32]byte{} },
	} {
		q := p
		change(&q)
		if got, err := r.EncodeAssignmentRecord(q); err == nil || got != nil {
			t.Fatal("invalid plan produced a record")
		}
	}
}
