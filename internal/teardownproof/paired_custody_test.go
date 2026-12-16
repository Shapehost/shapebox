package teardownproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedCustody(t *testing.T) {
	plan, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation, Seq: 2, Hash: [32]byte{1}}
	r := PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: plan, GenerationSHA256: generation,
		Challenge: plan, ExportSHA256: generation, ApprovalSHA256: plan, QualificationChallengeID: plan[:32], QualificationReceiptSHA256: generation,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2}, Successor: anchor}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	key := [32]byte(private.Public().(ed25519.PublicKey))
	record, commitment := sha256.Sum256([]byte("record")), sha256.Sum256([]byte("commitment"))
	var zero [32]byte
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(raw)
	const domain = "shapebox/teardown-paired-custody/v1\x00"
	want := bytes.Join([][]byte{[]byte(domain), scope[:], record[:], commitment[:], key[:]}, nil)
	msg, err := r.CustodyMessage(record, commitment, key)
	if err != nil || !bytes.Equal(msg, want) {
		t.Fatal("wrong custody signing bytes", err)
	}
	sign := func(body []byte) []byte {
		return append(bytes.Clone(body), ed25519.Sign(private, body)...)
	}
	envelope := sign(want)
	digest := sha256.Sum256(envelope)
	got, pin, err := r.VerifyCustody(envelope, key, digest)
	if len(envelope) != PairedCustodySize || err != nil || got != record || pin != commitment {
		t.Fatal("wrong custody readback", err)
	}

	refuse := func(obs PairedRevalidation, data []byte, public, hash [32]byte) {
		t.Helper()
		if got, pin, err := obs.VerifyCustody(data, public, hash); err == nil || got != zero || pin != zero {
			t.Fatal("invalid custody returned pins")
		}
	}
	refuse(r, envelope, key, zero)
	refuse(r, envelope, key, sha256.Sum256(msg))
	refuse(r, envelope, zero, digest)
	refuse(r, envelope, r.InventoryKey, digest)
	refuse(r, envelope, [32]byte{9}, digest)
	changed := r
	changed.SecondAdmin = "third"
	refuse(changed, envelope, key, digest)
	changed = r
	changed.InstallPlanSHA256, changed.Successor.InstallPlanSHA256 = generation, generation
	refuse(changed, envelope, key, digest)
	changed = r
	changed.Successor.Hash[0]++
	refuse(changed, envelope, key, digest)

	for _, data := range [][]byte{nil, envelope[:len(envelope)-1], append(bytes.Clone(envelope), 0)} {
		refuse(r, data, key, sha256.Sum256(data))
	}
	bad := bytes.Clone(envelope)
	bad[len(bad)-1] ^= 1
	refuse(r, bad, key, sha256.Sum256(bad))
	for _, offset := range []int{0, len(domain), len(domain) + 96} {
		body := bytes.Clone(want)
		body[offset] ^= 1
		data := sign(body)
		refuse(r, data, key, sha256.Sum256(data))
	}
	for _, offset := range []int{len(domain) + 32, len(domain) + 64} {
		body := bytes.Clone(want)
		clear(body[offset : offset+32])
		data := sign(body)
		refuse(r, data, key, sha256.Sum256(data))
		body[offset] = 1
		refuse(r, sign(body), key, digest)
	}

	invalid := r
	invalid.SecondAdmin = r.Actor
	for _, tc := range []struct {
		obs                     PairedRevalidation
		record, commitment, key [32]byte
	}{
		{invalid, record, commitment, key},
		{r, zero, commitment, key},
		{r, record, zero, key},
		{r, record, commitment, zero},
		{r, record, commitment, r.InventoryKey},
	} {
		if msg, err := tc.obs.CustodyMessage(tc.record, tc.commitment, tc.key); err == nil || msg != nil {
			t.Fatal("invalid custody emitted signing bytes")
		}
	}
}
