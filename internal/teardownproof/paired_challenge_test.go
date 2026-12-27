package teardownproof

import (
	"bytes"
	"strings"
	"testing"
)

func TestPairedChallenge(t *testing.T) {
	client := qualifiedClientFixture()
	digest := strings.Repeat("e", 64)
	pin := PairedRevalidation{
		Actor: "admin", SecondAdmin: "second", NodeID: client.NodeID, InstallPlanSHA256: digest,
		GenerationSHA256: client.GenerationSHA256, Challenge: digest, ExportSHA256: digest, ApprovalSHA256: digest,
		QualificationChallengeID: client.ChallengeID, QualificationReceiptSHA256: client.ReceiptSHA256,
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{20},
		Successor: AssignmentAnchor{NodeID: client.NodeID, InstallPlanSHA256: digest, GenerationSHA256: client.GenerationSHA256, Seq: 2, Hash: [32]byte{1}},
	}
	plan := PairedPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4},
		Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte{9}}
	nonce := [32]byte{0xff, 0, 0x0a, 31: 0x80}
	history := PairedChallenge{Expected: pin}
	review := PairedChallenge{Expected: pin, Purpose: QualifiedReview, Plan: plan, Client: client}
	pre := review
	pre.Purpose = QualifiedPreApply
	refuse := func(t *testing.T, c PairedChallenge, raw []byte) {
		t.Helper()
		if got, err := c.Match(raw); err == nil || got != [32]byte{} {
			t.Fatal("returned a nonce for a mismatched request")
		}
	}
	for name, local := range map[string]PairedChallenge{"history": history, "review": review, "pre-apply": pre} {
		t.Run(name, func(t *testing.T) {
			var want []byte
			var err error
			switch name {
			case "history":
				want, err = pin.Message(nonce)
			case "review":
				want, err = pin.QualifiedPlanMessage(plan, client, nonce)
			case "pre-apply":
				want, err = pin.QualifiedPreApplyMessage(plan, client, nonce)
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := local.Encode(nonce)
			if err != nil || len(raw) > MaxPairedChallengeBytes || !bytes.Equal(raw, want) {
				t.Fatal("request differs from signed domain", err)
			}
			if got, err := local.Match(raw); err != nil || got != nonce {
				t.Fatal("nonce mismatch", err)
			}
			if b, err := local.Encode([32]byte{}); err == nil || b != nil {
				t.Fatal("encoded zero nonce")
			}
			for _, other := range []PairedChallenge{history, review, pre} {
				if other != local {
					refuse(t, other, raw)
				}
			}
			for _, n := range []int{0, 31, 32, len(pairedHistoryDomain) + 31, len(raw) - 1} {
				refuse(t, local, raw[:n])
			}
			refuse(t, local, append(bytes.Clone(raw), 0))
			refuse(t, local, make([]byte, MaxPairedChallengeBytes+1))
			bad := bytes.Clone(raw)
			bad[0] ^= 1
			refuse(t, local, bad)
			offset := bytes.Index(raw, nonce[:])
			if offset < 0 {
				t.Fatal("missing binary nonce")
			}
			bad = bytes.Clone(raw)
			clear(bad[offset : offset+32])
			refuse(t, local, bad)
			changed := local
			changed.Expected.Successor.Seq++
			refuse(t, changed, raw)
			changed = local
			changed.Expected.SecondAdmin = "third"
			refuse(t, changed, raw)
			if local.Purpose != "" {
				changed = local
				changed.Client.Sequence++
				refuse(t, changed, raw)
				changed = local
				changed.Plan.Graph[0] ^= 1
				refuse(t, changed, raw)
			}
		})
	}
	for _, bad := range []PairedChallenge{
		{}, {Expected: pin, Plan: plan}, {Expected: pin, Client: client},
		{Expected: pin, Purpose: "other", Plan: plan, Client: client},
		{Expected: pin, Purpose: QualifiedPreApply, Plan: plan},
		{Expected: pin, Purpose: QualifiedReview, Client: client},
	} {
		if b, err := bad.Encode(nonce); err == nil || b != nil {
			t.Fatal("encoded invalid local challenge")
		}
	}
}
