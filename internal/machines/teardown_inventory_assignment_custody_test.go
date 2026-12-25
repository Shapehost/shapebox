package machines

import (
	"context"
	"crypto/ed25519"
	"testing"
	"testing/synctest"
	"time"
)

func TestAssignmentCustodyAuthority(t *testing.T) {
	anchor := assignmentAnchorFixture(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	key := [32]byte(pub)
	proof, err := anchor.custodyProof(key)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := anchor.encode()
	if err != nil || proof.Anchor != digest || proof.PlanSHA256 != anchor.PlanSHA256 ||
		proof.Installation != anchor.Pins.Scope.Installation || proof.Challenge != anchor.Pins.Scope.Challenge ||
		!proof.matches(anchor, key) {
		t.Fatal("proof does not identify the retained assignment", err)
	}

	auth := assignmentCustodyAuthority{Key: key, Installation: proof.Installation, Challenge: proof.Challenge}
	resolve := func(t *testing.T, ctx context.Context, a assignmentCustodyAuthority, accept bool) {
		t.Helper()
		got, err := a.resolve(ctx, anchor.PlanSHA256)
		if accept {
			if err != nil || got != proof {
				t.Fatal("missing or changed custody proof", err)
			}
		} else if err != ErrConflict || got != (assignmentCustodyProof{}) {
			t.Fatal("expected conflict without custody material", err)
		}
	}
	sign := func(t *testing.T, p assignmentCustodyProof, nonce [32]byte) []byte {
		t.Helper()
		message, err := p.message(nonce, key)
		if err != nil {
			t.Fatal(err)
		}
		return ed25519.Sign(priv, message)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, name := range []string{"fresh", "repeated", "stale nonce"} {
		t.Run(name, func(t *testing.T) {
			a := auth
			seen := map[[32]byte]bool{}
			var first []byte
			a.Fetch = func(_ context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
				if nonce == [32]byte{} || seen[nonce] {
					t.Fatal("missing or repeated custody nonce")
				}
				seen[nonce] = true
				if name == "stale nonce" && first != nil {
					return proof, first, nil
				}
				first = sign(t, proof, nonce)
				return proof, first, nil
			}
			resolve(t, ctx, a, true)
			if len(seen) != 1 {
				t.Fatal("expected one custody lookup")
			}
			if name != "fresh" {
				resolve(t, ctx, a, name == "repeated")
				if len(seen) != 2 {
					t.Fatal("expected a fresh lookup after the first response")
				}
			}
		})
	}

	// Even a correctly signed selector must match the independent inputs.
	for _, name := range []string{"installation", "challenge", "plan", "anchor", "wrong key", "unavailable"} {
		t.Run(name, func(t *testing.T) {
			a := auth
			a.Fetch = func(_ context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
				p := proof
				switch name {
				case "installation":
					p.Installation.Enrollment[1] ^= 1
				case "challenge":
					p.Challenge = anchor.Pins.Scope.GenerationSHA256
				case "plan":
					p.PlanSHA256[1] ^= 1
				case "anchor":
					sig := sign(t, p, nonce)
					p.Anchor[1] ^= 1
					return p, sig, nil
				case "wrong key":
					message, err := p.message(nonce, key)
					if err != nil {
						t.Fatal(err)
					}
					_, other, err := ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatal(err)
					}
					defer clear(other)
					return p, ed25519.Sign(other, message), nil
				case "unavailable":
					return p, sign(t, p, nonce), context.DeadlineExceeded
				}
				return p, sign(t, p, nonce), nil
			}
			resolve(t, ctx, a, false)
		})
	}
	t.Run("substituted anchor", func(t *testing.T) {
		other := anchor
		other.RecordSHA256[1] ^= 1
		replacement, err := other.custodyProof(key)
		if err != nil || !replacement.matches(other, key) || proof.matches(other, key) {
			t.Fatal("original proof must distinguish another valid anchor", err)
		}
	})
	t.Run("shared role key", func(t *testing.T) {
		for _, k := range [][32]byte{anchor.Witness, anchor.ResponseKey, anchor.Pins.Scope.Key, anchor.Pins.Keys[0], anchor.Pins.Keys[1]} {
			if p, err := anchor.custodyProof(k); err != ErrConflict || p != (assignmentCustodyProof{}) {
				t.Fatal("custodian shares a review key", err)
			}
		}
	})
	t.Run("unbounded", func(t *testing.T) {
		a := auth
		a.Fetch = func(context.Context, [32]byte) (assignmentCustodyProof, []byte, error) {
			t.Fatal("unbounded lookup contacted the custodian")
			return assignmentCustodyProof{}, nil, ErrConflict
		}
		resolve(t, context.Background(), a, false)
	})
	t.Run("late", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			a := auth
			a.Fetch = func(_ context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
				sig := sign(t, proof, nonce)
				time.Sleep(time.Second)
				synctest.Wait()
				return proof, sig, nil
			}
			resolve(t, ctx, a, false)
			if ctx.Err() != context.DeadlineExceeded {
				t.Fatal("expected expiry during custody lookup")
			}
		})
	})
}
