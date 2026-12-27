//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestPairedServiceSession(t *testing.T) {
	for _, name := range []string{"eleven", "replay", "stage", "selector", "retained", "readmission", "failure", "invalid_signature", "canceled", "concurrent"} {
		t.Run(name, func(t *testing.T) {
			final, signer, _, _ := pairedHTTPFixture(t)
			history := teardownproof.PairedChallenge{Expected: final.Expected}
			review := final
			review.Purpose = teardownproof.QualifiedReview
			binding := serviceReviewBinding{plan: final.Plan, selector: [32]byte{41}, approved: [32]byte{42}}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			session, err := newPairedServiceSession(ctx, final.Expected, final.Client, final.Plan.ResponseKey)
			if err != nil {
				t.Fatal(err)
			}
			encode := func(c teardownproof.PairedChallenge, n byte) []byte {
				t.Helper()
				raw, err := c.Encode([32]byte{n})
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			unexpected := func(context.Context, teardownproof.PairedChallenge, [32]byte, serviceReviewBinding, []byte) ([]byte, error) {
				t.Error("refused request reached issuer")
				return nil, ErrConflict
			}
			refuse := func(c teardownproof.PairedChallenge, n byte) {
				t.Helper()
				if sig, err := session.respond(encode(c, n), unexpected); err != ErrConflict || sig != nil {
					t.Fatal("accepted out-of-sequence request", n, err)
				}
			}
			admit := func(c teardownproof.PairedChallenge) {
				t.Helper()
				if err := session.admit(c.Purpose, binding); err != nil {
					t.Fatal("admission", c.Purpose, err)
				}
			}
			calls := 0
			for n := byte(1); n <= 11; n++ {
				want := history
				var pins serviceReviewBinding
				switch n {
				case 4:
					if name == "stage" {
						refuse(history, n)
						if session.admit(final.Purpose, binding) != ErrConflict {
							t.Fatal("admitted pre-apply before review")
						}
					}
					admit(review)
				case 7:
					want, pins = review, binding
					if name == "stage" {
						refuse(history, n)
						refuse(final, n)
					}
					if name == "replay" {
						refuse(review, 1)
					}
				case 8:
					if name == "readmission" {
						refuse(history, n)
						refuse(final, 11)
						if session.admit(review.Purpose, binding) != ErrConflict {
							t.Fatal("repeated review admission")
						}
					}
					if name == "selector" || name == "retained" {
						other := binding
						if name == "selector" {
							other.selector[0]++
						} else {
							other.approved[0]++
						}
						if session.admit(final.Purpose, other) != ErrConflict {
							t.Fatal("accepted substituted supervisor pin")
						}
						refuse(history, n)
					}
					admit(final)
					if name == "replay" {
						refuse(history, 7)
					}
				case 11:
					want, pins = final, binding
					if name == "stage" {
						refuse(review, n)
						refuse(history, n)
					}
					if name == "replay" {
						refuse(final, 7)
						refuse(final, 10)
					}
				default:
					if name == "stage" {
						refuse(review, n)
						refuse(final, n)
					}
				}

				raw := encode(want, n)
				sig, err := session.respond(raw, func(step context.Context, local teardownproof.PairedChallenge, nonce [32]byte, got serviceReviewBinding, msg []byte) ([]byte, error) {
					calls++
					if step.Err() != nil || local != want || nonce != [32]byte{n} || got != pins || !bytes.Equal(msg, raw) {
						t.Fatal("incorrect issuer inputs", n)
					}
					signature := ed25519.Sign(signer, msg)
					if n == 7 {
						switch name {
						case "failure":
							return signature, ErrConflict
						case "invalid_signature":
							signature[0] ^= 1
						case "canceled":
							cancel()
						case "concurrent":
							// A second valid nonce must fail immediately while the
							// first signing call is blocked, without reaching issuance.
							other := encode(review, 23)
							done := make(chan bool, 1)
							go func() {
								reply, e := session.respond(other, unexpected)
								done <- e == ErrConflict && reply == nil
							}()
							select {
							case ok := <-done:
								if !ok {
									t.Fatal("accepted concurrent issuance")
								}
							case <-time.After(3 * time.Second):
								t.Fatal("concurrent issuance waited for issuer")
							}
						}
					}
					return signature, nil
				})
				if calls != int(n) {
					t.Fatal("unexpected issuance count", calls)
				}
				if n == 7 && (name == "failure" || name == "invalid_signature" || name == "canceled") {
					if err != ErrConflict || sig != nil {
						t.Fatal("released uncertain signature", err)
					}
					refuse(review, n)
					refuse(review, 23)
					refuse(history, 24)
					if session.admit(final.Purpose, binding) != ErrConflict {
						t.Fatal("advanced failed session")
					}
					return
				}
				if err != nil || !ed25519.Verify(final.Plan.ResponseKey[:], raw, sig) {
					t.Fatal("missing verified reply", n, err)
				}
			}
			refuse(history, 12)
			refuse(final, 13)
			if session.admit(final.Purpose, binding) != ErrConflict {
				t.Fatal("reopened completed session")
			}
		})
	}
}
