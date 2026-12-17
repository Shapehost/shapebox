package teardownproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedReference(t *testing.T) {
	plan, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	anchor := AssignmentAnchor{NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation, Seq: 2, Hash: [32]byte{1}}
	r := PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: anchor.NodeID, InstallPlanSHA256: plan, GenerationSHA256: generation,
		Challenge: plan, ExportSHA256: generation, ApprovalSHA256: plan, QualificationChallengeID: plan[:32], QualificationReceiptSHA256: generation,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2}, Successor: anchor}
	ref := PairedReference{
		Key: sha256.Sum256([]byte("custody key")), Digest: sha256.Sum256([]byte("signed envelope")),
		Device: 0x8102030405060708, Inode: 0xf1f2f3f4f5f6f7f8,
	}
	observation, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	scope := sha256.Sum256(observation)
	const domain = "shapebox/teardown-paired-reference/v1\x00"
	want := bytes.Join([][]byte{[]byte(domain), scope[:], ref.Key[:], ref.Digest[:],
		{0x81, 2, 3, 4, 5, 6, 7, 8}, {0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8}}, nil)
	raw, err := r.ReferenceMessage(ref)
	if err != nil || len(raw) != PairedReferenceSize || !bytes.Equal(raw, want) {
		t.Fatal("wrong paired reference bytes", err)
	}
	pin := sha256.Sum256(raw)
	if got, err := r.RecoverReference(raw, pin); err != nil || got != ref {
		t.Fatal("reference did not round trip", err)
	}
	zeroDevice := ref
	zeroDevice.Device = 0
	zeroRaw, err := r.ReferenceMessage(zeroDevice)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.RecoverReference(zeroRaw, sha256.Sum256(zeroRaw)); err != nil || got != zeroDevice {
		t.Fatal("device zero rejected", err)
	}

	refuse := func(obs PairedRevalidation, data []byte, digest [32]byte) {
		t.Helper()
		if got, err := obs.RecoverReference(data, digest); err == nil || got != (PairedReference{}) {
			t.Fatal("invalid reference returned custody information")
		}
	}
	refuse(r, raw, [32]byte{})
	refuse(r, raw, ref.Digest)
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		refuse(r, changed, pin)
	}
	for _, data := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		refuse(r, data, sha256.Sum256(data))
	}
	for _, offset := range []int{0, len(domain)} {
		data := bytes.Clone(raw)
		data[offset] ^= 1
		refuse(r, data, sha256.Sum256(data))
	}
	other := r
	other.SecondAdmin = "third"
	refuse(other, raw, pin)
	other = r
	other.InstallPlanSHA256, other.Successor.InstallPlanSHA256 = generation, generation
	refuse(other, raw, pin)
	other = r
	other.Successor.Hash[0]++
	refuse(other, raw, pin)
	other = r
	other.SecondAdmin = r.Actor
	if msg, err := other.ReferenceMessage(ref); err == nil || msg != nil {
		t.Fatal("invalid observation produced a reference")
	}
	const start = len(domain) + 32
	for name, change := range map[string]func(*PairedReference, []byte){
		"empty key": func(c *PairedReference, fields []byte) {
			c.Key = [32]byte{}
			clear(fields[:32])
		},
		"shared key": func(c *PairedReference, fields []byte) {
			c.Key = r.InventoryKey
			copy(fields[:32], c.Key[:])
		},
		"empty digest": func(c *PairedReference, fields []byte) {
			c.Digest = [32]byte{}
			clear(fields[32:64])
		},
		"empty inode": func(c *PairedReference, fields []byte) {
			c.Inode = 0
			clear(fields[72:])
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, data := ref, bytes.Clone(raw)
			change(&c, data[start:])
			if msg, err := r.ReferenceMessage(c); err == nil || msg != nil {
				t.Fatal("invalid pins produced a reference")
			}
			if got, err := r.RecoverReference(data, sha256.Sum256(data)); err == nil || got != (PairedReference{}) {
				t.Fatal("invalid fields survived a matching pin")
			}
		})
	}
}
