package machines

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestCustomerApprovalPublication(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	for _, tc := range []string{"valid", "withdraw before", "withdraw during", "replace during", "cancel during", "expired", "stale floor", "wrong project", "wrong installation", "wrong generation", "wrong origin", "zero nonce", "zero receipt", "empty signature", "short signature", "signer failure"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			project := strings.Repeat("a", 32)
			a := customerPreviewAssignment{Installation: [32]byte{1}, Revision: [32]byte{2}, Project: project, Generation: 4, Dashboard: "https://example.com", Origin: "https://apps.example.org", Registration: "example.org", Expires: time.Now().Add(time.Hour)}
			set := customerAuthoritySet{project: project, installation: a.Installation, binding: customerReservation{BindingID: strings.Repeat("b", 32), Generation: 4}, origin: a.Origin, assignment: a}
			var source customerReviewSource
			floor := int64(3)
			expectSign := true
			switch tc {
			case "expired":
				set.assignment.Expires = time.Now().Add(-time.Hour)
				expectSign = false
			case "wrong project":
				set.project = strings.Repeat("c", 32)
				expectSign = false
			case "wrong installation":
				set.installation[0]++
				expectSign = false
			case "wrong generation":
				set.binding.Generation++
				expectSign = false
			case "wrong origin":
				set.origin = "https://other.example.org"
				expectSign = false
			case "stale floor":
				floor = 4
				expectSign = false
			}
			review := source.publish(set)
			if tc == "withdraw before" {
				source.withdraw()
				expectSign = false
			}
			nonce, receipt := [32]byte{5}, [32]byte{6}
			switch tc {
			case "zero nonce":
				nonce = [32]byte{}
				expectSign = false
			case "zero receipt":
				receipt = [32]byte{}
				expectSign = false
			}
			calls := 0
			d, sig, err := review.answerCustomerApproval(ctx, receipt, floor, nonce, func(ctx context.Context, msg []byte) ([]byte, error) {
				calls++
				switch tc {
				case "withdraw during":
					source.withdraw()
				case "replace during":
					source.publish(set)
				case "cancel during":
					cancel()
				case "empty signature":
					return nil, nil
				case "short signature":
					return ed25519.Sign(priv, msg)[:ed25519.SignatureSize-1], nil
				case "signer failure":
					return ed25519.Sign(priv, msg), ErrConflict
				}
				return ed25519.Sign(priv, msg), nil
			})
			if (calls == 1) != expectSign || calls > 1 {
				t.Fatal("unexpected signer invocation", calls)
			}
			if tc != "valid" {
				if err != ErrConflict || d != (customerApproval{}) || sig != nil {
					t.Fatal("released approval on failure")
				}
				return
			}
			msg, e := d.message(nonce)
			if err != nil || e != nil || !ed25519.Verify(pub, msg, sig) || d.Assignment != a.commitment(set.binding.BindingID) || d.Receipt != receipt || d.InvalidThrough != floor {
				t.Fatal("invalid approval")
			}
		})
	}
}
