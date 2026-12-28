//go:build integration && unix

package nodeclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestPairedChallengeInterop(t *testing.T) {
	for _, purpose := range []teardownproof.QualifiedPurpose{teardownproof.QualifiedReview, teardownproof.QualifiedPreApply} {
		for _, fault := range []string{"exact", "other_leaf", "other_purpose", "wrong_signature"} {
			t.Run(string(purpose)+"/"+fault, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				mux := http.NewServeMux()
				open, _ := commandClientFixture(t, mux)
				client := open()
				defer client.Close()
				leaf, _ := pem.Decode(client.state.CertificatePEM)
				csr, _ := pem.Decode(client.state.CSRPEM)
				if leaf == nil || csr == nil {
					t.Fatal("missing fixture identity")
				}
				key, signer, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC().Truncate(time.Second)
				issued := now.Add(-time.Minute).UnixMicro()
				digest := strings.Repeat("a", 64)
				q := teardownproof.QualifiedClient{NodeID: commandTestNode, ChallengeID: digest[:32], GenerationSHA256: digest, ReceiptSHA256: digest, Certificate: sha256.Sum256(leaf.Bytes), CSR: sha256.Sum256(csr.Bytes), RequestKeySHA256: [32]byte{3}, Sequence: 2, Epoch: 1, IssuedMicros: issued, AcceptedMicros: issued + 1_000_000, ExpiresMicros: issued + 300_000_000, ValidUntilMicros: issued + 901_000_000}
				if fault == "other_leaf" {
					q.Certificate[0] ^= 1
				}
				history := teardownproof.PairedRevalidation{Actor: "admin", SecondAdmin: "second", NodeID: q.NodeID, InstallPlanSHA256: digest, GenerationSHA256: digest, Challenge: digest, ExportSHA256: digest, ApprovalSHA256: digest, QualificationChallengeID: q.ChallengeID, QualificationReceiptSHA256: digest, Snapshot: 1, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 180, InventoryKey: [32]byte{9}, Successor: teardownproof.AssignmentAnchor{NodeID: q.NodeID, InstallPlanSHA256: digest, GenerationSHA256: digest, Seq: 2, Hash: [32]byte{1}}}
				plan := teardownproof.PairedPlan{Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4}, Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte(key)}
				local := teardownproof.PairedChallenge{Expected: history, Client: q, Plan: plan, Purpose: purpose}
				var nonce [32]byte
				rand.Read(nonce[:])
				message, err := local.Encode(nonce)
				if err != nil {
					t.Fatal(err)
				}
				sig := ed25519.Sign(signer, message)
				if fault == "wrong_signature" {
					sig[0] ^= 1
				}
				if fault == "other_purpose" {
					if purpose == teardownproof.QualifiedReview {
						local.Purpose = teardownproof.QualifiedPreApply
					} else {
						local.Purpose = teardownproof.QualifiedReview
					}
				}
				mux.Handle("/", machines.PairedHTTPFixture(ctx, local, nonce, sig))
				got, err := client.PairedChallenge(ctx, message)
				if fault == "exact" {
					if err != nil || !ed25519.Verify(key, message, got) {
						t.Fatal("interoperability failure", err)
					}
				} else if err == nil || got != nil {
					t.Fatal("ambiguous response reached client")
				}
			})
		}
	}
}
