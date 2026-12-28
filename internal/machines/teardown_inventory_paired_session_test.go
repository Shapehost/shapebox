//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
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
			session, err := reservedPairedSession(t, ctx, final.Expected, final.Client, final.Plan.ResponseKey)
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

func TestPairedServiceDelivery(t *testing.T) {
	final, signer, _, _ := pairedHTTPFixture(t)
	history := teardownproof.PairedChallenge{Expected: final.Expected}
	raw, err := history.Encode([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"request deadline", "supervisor deadline", "expired request", "unbounded request", "canceled request",
		"canceled supervisor", "cancel during signing", "wrong key", "wrong client", "wrong expected",
		"wrong purpose", "wrong observation", "bad signature", "publish failure",
	} {
		t.Run(name, func(t *testing.T) {
			actor := audit.Request{UserID: final.Expected.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: final.Client.ChallengeID}
			opening, closeSession := context.WithTimeout(audit.WithRequest(t.Context(), actor), time.Minute)
			defer closeSession()
			session, err := reservedPairedSession(t, opening, final.Expected, final.Client, final.Plan.ResponseKey)
			if err != nil {
				t.Fatal(err)
			}
			foreign := audit.WithRequest(t.Context(), audit.Request{UserID: final.Expected.SecondAdmin})
			timeout := 15 * time.Second
			if name == "supervisor deadline" {
				timeout = 2 * time.Minute
			} else if name == "expired request" {
				timeout = -time.Second
			}
			request, cancel := context.WithTimeout(foreign, timeout)
			defer cancel()
			want, client, key := history, final.Client, final.Plan.ResponseKey
			switch name {
			case "unbounded request":
				request = context.WithoutCancel(foreign)
			case "canceled request":
				cancel()
			case "canceled supervisor":
				closeSession()
			case "wrong key":
				key[0] ^= 1
			case "wrong client":
				client.Sequence++
			case "wrong expected":
				want.Expected.Successor.Hash[0] ^= 1
			case "wrong purpose":
				want = final
			}
			calls, publications := 0, 0
			got, sig, err := session.deliver(request, raw, want, client, key, func(step context.Context, pins serviceReviewBinding, msg []byte) (teardownproof.PairedRevalidation, []byte, error) {
				calls++
				who, ok := audit.RequestFrom(step)
				if !ok || who != actor || !pairedCustodyLive(step) || pins != (serviceReviewBinding{}) || !bytes.Equal(msg, raw) {
					t.Fatal("delivery changed the supervisor identity or history request")
				}
				end, _ := request.Deadline()
				if limit, _ := opening.Deadline(); limit.Before(end) {
					end = limit
				}
				if deadline, ok := step.Deadline(); !ok || !deadline.Equal(end) {
					t.Fatal("wrong delivery deadline", deadline, end)
				}
				observation := final.Expected
				reply := ed25519.Sign(signer, msg)
				switch name {
				case "cancel during signing":
					cancel()
					select {
					case <-step.Done():
					case <-time.After(3 * time.Second):
						t.Fatal("request cancellation did not reach issuer")
					}
				case "wrong observation":
					observation.Snapshot++
				case "bad signature":
					reply[0] ^= 1
				}
				return observation, reply, nil
			}, func(reply []byte) error {
				publications++
				if !ed25519.Verify(key[:], raw, reply) {
					t.Fatal("published an unverified signature")
				}
				if name == "publish failure" {
					return context.Canceled
				}
				return nil
			})
			if name == "request deadline" || name == "supervisor deadline" {
				if err != nil || calls != 1 || publications != 1 || got != history.Expected || !ed25519.Verify(key[:], raw, sig) || session.completed != 1 || session.failed {
					t.Fatal("missing verified delivery", err, calls)
				}
				return
			}
			if err != ErrConflict || got != (teardownproof.PairedRevalidation{}) || sig != nil || session.completed != 0 {
				t.Fatal("released a refused delivery", err, calls)
			}
			if name == "publish failure" {
				if calls != 1 || publications != 1 || !session.failed {
					t.Fatal("failed publication left session reusable")
				}
				return
			}
			if publications != 0 {
				t.Fatal("published a refused delivery")
			}
			switch name {
			case "cancel during signing", "wrong observation", "bad signature":
				if calls != 1 || !session.failed {
					t.Fatal("ambiguous response did not retire the session", calls)
				}
			case "wrong expected", "wrong purpose":
				if calls != 0 || !session.failed {
					t.Fatal("wrong supervisor selection reached issuer or allowed retry")
				}
			default:
				if calls != 0 || session.failed {
					t.Fatal("invalid request spent a nonce", calls)
				}
			}
		})
	}
}

func TestPairedDeliveryAdmissionDuringPublication(t *testing.T) {
	final, signer, _, _ := pairedHTTPFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	session, err := reservedPairedSession(t, ctx, final.Expected, final.Client, final.Plan.ResponseKey)
	if err != nil {
		t.Fatal(err)
	}
	history := teardownproof.PairedChallenge{Expected: final.Expected}
	binding := serviceReviewBinding{plan: final.Plan, selector: [32]byte{41}, approved: [32]byte{42}}
	publications := 0
	for n := byte(1); n <= 3; n++ {
		raw, err := history.Encode([32]byte{n})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = session.deliver(ctx, raw, history, final.Client, final.Plan.ResponseKey, func(_ context.Context, _ serviceReviewBinding, msg []byte) (teardownproof.PairedRevalidation, []byte, error) {
			return final.Expected, ed25519.Sign(signer, msg), nil
		}, func(sig []byte) error {
			publications++
			if !ed25519.Verify(final.Plan.ResponseKey[:], raw, sig) {
				t.Fatal("wrong published signature")
			}
			if n == 3 {
				done := make(chan error, 1)
				go func() { done <- session.admit(teardownproof.QualifiedReview, binding) }()
				select {
				case err := <-done:
					if err != ErrConflict {
						t.Fatal("admitted review before publication finished")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("concurrent admission blocked during publication")
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if publications != 3 || session.admit(teardownproof.QualifiedReview, binding) != nil {
		t.Fatal("review admission after publication failed")
	}
}
