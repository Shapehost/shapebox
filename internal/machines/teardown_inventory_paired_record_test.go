package machines

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func pairedRecordFixture(body []byte) (teardownproof.PairedRevalidation, teardownSignedReview, [2][]byte) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	h := sha256.Sum256(body)
	plan, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	anchor := teardownproof.AssignmentAnchor{NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation, Seq: 2, Hash: [32]byte{3}}
	expected := teardownproof.PairedRevalidation{
		Actor: "first", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: plan, GenerationSHA256: generation,
		Challenge: plan, ExportSHA256: hex.EncodeToString(h[:]), ApprovalSHA256: generation,
		QualificationChallengeID: plan[:32], QualificationReceiptSHA256: generation, Snapshot: 2, IssuedAt: 1, ExpiresAt: 301,
		InventoryKey: [32]byte(key.Public().(ed25519.PublicKey)), Successor: anchor,
	}
	// The codec handles opaque approval signatures. The issuer verifies
	// them against the exact statement and both independent admin keys.
	return expected, teardownSignedReview{Body: body, Signature: ed25519.Sign(key, body)},
		[2][]byte{bytes.Repeat([]byte{1}, ed25519.SignatureSize), bytes.Repeat([]byte{2}, ed25519.SignatureSize)}
}

func TestPairedRecord(t *testing.T) {
	expected, inventory, approvals := pairedRecordFixture([]byte("export"))
	raw, pin, err := encodePairedRecord(expected, inventory, approvals)
	if err != nil || pin != sha256.Sum256(raw) {
		t.Fatal("encode", err)
	}
	msg, err := expected.Message(sha256.Sum256(inventory.Body))
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(msg)
	want := bytes.Join([][]byte{[]byte("shapebox/teardown-paired-issuer/v1\x00"), scope[:],
		{0, 0, 0, 6}, inventory.Body, inventory.Signature, approvals[0], approvals[1]}, nil)
	if !bytes.Equal(raw, want) {
		t.Fatal("unexpected record encoding")
	}
	refuse := func(data []byte, digest [32]byte, observation teardownproof.PairedRevalidation) {
		t.Helper()
		got, sigs, err := decodePairedRecord(data, digest, observation)
		if err == nil || got.Body != nil || got.Signature != nil || sigs[0] != nil || sigs[1] != nil {
			t.Fatal("returned material for invalid record")
		}
	}
	refuse(raw, [32]byte{}, expected)
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		refuse(changed, pin, expected)
		if i < len(raw)-2*ed25519.SignatureSize {
			refuse(changed, sha256.Sum256(changed), expected)
		}
	}
	for _, data := range [][]byte{nil, raw[:pairedRecordFixed], raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		refuse(data, sha256.Sum256(data), expected)
	}
	other := expected
	other.InstallPlanSHA256, other.Successor.InstallPlanSHA256 = expected.GenerationSHA256, expected.GenerationSHA256
	refuse(raw, pin, other)
	other = expected
	other.SecondAdmin = "third"
	refuse(raw, pin, other)
	other = expected
	other.Successor.Hash[0]++
	refuse(raw, pin, other)
	got, sigs, err := decodePairedRecord(raw, pin, expected)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if !bytes.Equal(got.Body, inventory.Body) || !bytes.Equal(got.Signature, inventory.Signature) ||
		!bytes.Equal(sigs[0], approvals[0]) || !bytes.Equal(sigs[1], approvals[1]) {
		t.Fatal("decoded record changed after input discarded")
	}
}

func TestPairedRecordBounds(t *testing.T) {
	expected, inventory, approvals := pairedRecordFixture([]byte{1})
	refuse := func(observation teardownproof.PairedRevalidation, inv teardownSignedReview, sigs [2][]byte) {
		t.Helper()
		if raw, pin, err := encodePairedRecord(observation, inv, sigs); err == nil || raw != nil || pin != [32]byte{} {
			t.Fatal("invalid input produced a record")
		}
	}
	other := expected
	other.SecondAdmin = expected.Actor
	refuse(other, inventory, approvals)
	other = expected
	other.ExportSHA256 = expected.GenerationSHA256
	refuse(other, inventory, approvals)
	for _, bad := range [][]byte{nil, make([]byte, 63), make([]byte, 64), make([]byte, 65)} {
		refuse(expected, teardownSignedReview{Body: inventory.Body, Signature: bad}, approvals)
		refuse(expected, inventory, [2][]byte{bad, approvals[1]})
		refuse(expected, inventory, [2][]byte{approvals[0], bad})
	}
	refuse(expected, inventory, [2][]byte{approvals[0], approvals[0]})
	refuse(pairedRecordFixture(nil))
	refuse(pairedRecordFixture(make([]byte, 4<<20+1)))
	for _, size := range []int{1, 4 << 20} {
		expected, inventory, approvals := pairedRecordFixture(make([]byte, size))
		raw, pin, err := encodePairedRecord(expected, inventory, approvals)
		if err != nil || len(raw) != maxPairedRecordSize-(4<<20)+size {
			t.Fatal("record boundary", size, err)
		}
		if _, _, err := decodePairedRecord(raw, pin, expected); err != nil {
			t.Fatal("decode boundary", size, err)
		}
	}
}
