package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

func challengeAnchorFixture(t *testing.T) pairedIssuerAnchor {
	t.Helper()
	r, inventory, approvals := pairedRecordFixture([]byte("export"))
	r.IssuedAt = time.Now().Unix()
	r.ExpiresAt = r.IssuedAt + 300
	_, record, err := encodePairedRecord(r, inventory, approvals)
	if err != nil {
		t.Fatal(err)
	}
	tip := r.Successor
	tip.Seq--
	tip.Hash = [32]byte{4}
	s := teardownReviewScope{
		Installation: teardownInstallationPins{PlanFile: [32]byte{1}, Intent: [32]byte{2}, Complete: [32]byte{3}, DataIdentity: [32]byte{4}, Enrollment: [32]byte{5}},
		Schema:       "fixture", Actor: r.Actor, NodeID: r.NodeID, GenerationSHA256: r.GenerationSHA256,
		InstallPlanSHA256: r.InstallPlanSHA256, Challenge: r.Challenge, QualificationChallengeID: r.QualificationChallengeID,
		Snapshot: r.Snapshot, Key: r.InventoryKey,
	}
	return pairedIssuerAnchor{
		Pins:     teardownExportPins{Scope: s, Tip: tip, SecondAdmin: r.SecondAdmin, Keys: [2][32]byte{{6}, {7}}},
		Expected: r, RecordPin: record, ReferencePin: [32]byte{8}, LockedReview: [32]byte{9}, Witness: [32]byte{10}, ResponseKey: [32]byte{11},
	}
}

func TestPairedCustodyChallenge(t *testing.T) {
	a := challengeAnchorFixture(t)
	_, pin, err := a.encode()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	key := [32]byte(pub)
	custodian := pairedCustodian{
		Key:     key,
		Observe: func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error) { return a, a.Pins.Scope, nil },
		Sign:    func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil },
	}
	auth := pairedCustodyAuthority{Key: key, Installation: a.Pins.Scope.Installation, Challenge: a.Pins.Scope.Challenge, Fetch: custodian.reply}
	refuse := func(ctx context.Context, authority pairedCustodyAuthority) {
		t.Helper()
		if got, err := authority.refresh(ctx); err != ErrConflict || got != (pairedCustodyProof{}) {
			t.Fatal("returned custody proof", err)
		}
	}
	denyReply := func(ctx context.Context, c pairedCustodian, n [32]byte) {
		t.Helper()
		if got, sig, err := c.reply(ctx, n); err != ErrConflict || got != (pairedCustodyProof{}) || sig != nil {
			t.Fatal("returned signed custody material", err)
		}
	}
	nonce := [32]byte{1}
	proof, err := auth.refresh(ctx)
	if err != nil || proof.Anchor != pin || proof.Installation != auth.Installation || proof.Challenge != auth.Challenge || !proof.matches(a, key) {
		t.Fatal("custody mismatch", err)
	}

	t.Run("fresh challenges", func(t *testing.T) {
		c, authority := custodian, auth
		reads := 0
		seen := map[[32]byte]bool{}
		c.Observe = func(ctx context.Context) (pairedIssuerAnchor, teardownReviewScope, error) {
			reads++
			return custodian.Observe(ctx)
		}
		authority.Fetch = func(ctx context.Context, n [32]byte) (pairedCustodyProof, []byte, error) {
			if n == ([32]byte{}) || seen[n] {
				t.Fatal("missing or repeated nonce")
			}
			seen[n] = true
			return c.reply(ctx, n)
		}
		source := authority.source(a)
		for i := range 5 {
			if got, err := source(ctx); err != nil || got != a.Pins.Scope || reads != 2*(i+1) || len(seen) != i+1 {
				t.Fatal("missing independent reads", reads, err)
			}
		}
	})
	t.Run("replayed reply", func(t *testing.T) {
		authority := auth
		var first [32]byte
		authority.Fetch = func(ctx context.Context, n [32]byte) (pairedCustodyProof, []byte, error) {
			if first == ([32]byte{}) {
				first = n
			} else if n == first {
				t.Fatal("nonce reused")
			}
			return custodian.reply(ctx, first)
		}
		if _, err := authority.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		refuse(ctx, authority)
	})
	for _, name := range []string{"wrong key", "signature", "short signature", "anchor", "scope", "installation", "challenge", "lost response", "late cancellation"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			authority := auth
			if name == "wrong key" {
				authority.Key[0] ^= 1
			}
			authority.Fetch = func(ctx context.Context, n [32]byte) (pairedCustodyProof, []byte, error) {
				p, sig, err := custodian.reply(ctx, n)
				if err != nil {
					t.Fatal(err)
				}
				switch name {
				case "signature":
					sig[0] ^= 1
				case "short signature":
					sig = sig[:63]
				case "anchor":
					p.Anchor[0] ^= 1
				case "scope":
					p.Scope[0] ^= 1
				case "installation":
					p.Installation.Enrollment[0] ^= 1
				case "challenge":
					p.Challenge = a.Expected.GenerationSHA256
				case "lost response":
					err = ErrConflict
				case "late cancellation":
					cancel()
				}
				return p, sig, err
			}
			refuse(ctx, authority)
		})
	}
	for name, change := range map[string]func(*teardownInstallationPins){
		"plan file":  func(p *teardownInstallationPins) { p.PlanFile[1]++ },
		"intent":     func(p *teardownInstallationPins) { p.Intent[1]++ },
		"receipt":    func(p *teardownInstallationPins) { p.Complete[1]++ },
		"data":       func(p *teardownInstallationPins) { p.DataIdentity[1]++ },
		"enrollment": func(p *teardownInstallationPins) { p.Enrollment[1]++ },
	} {
		t.Run("same node reinstall/"+name, func(t *testing.T) {
			authority := auth
			change(&authority.Installation)
			refuse(ctx, authority)
		})
	}
	t.Run("different review", func(t *testing.T) {
		authority := auth
		authority.Challenge = a.Expected.GenerationSHA256
		refuse(ctx, authority)
	})
	for name, change := range map[string]func(*pairedIssuerAnchor){
		"record":    func(v *pairedIssuerAnchor) { v.RecordPin[0]++ },
		"reference": func(v *pairedIssuerAnchor) { v.ReferencePin[0]++ },
		"review":    func(v *pairedIssuerAnchor) { v.LockedReview[0]++ },
		"schema":    func(v *pairedIssuerAnchor) { v.Pins.Scope.Schema = "other" },
		"revision":  func(v *pairedIssuerAnchor) { v.Pins.Scope.Snapshot++; v.Expected.Snapshot++ },
	} {
		t.Run("different anchor/"+name, func(t *testing.T) {
			v := a
			change(&v)
			if _, _, err := v.encode(); err != nil {
				t.Fatal(err)
			}
			if proof.matches(v, key) {
				t.Fatal("accepted a different retained anchor")
			}
			if got, err := auth.source(v)(ctx); err != ErrConflict || got != (teardownReviewScope{}) {
				t.Fatal("released a different scope", err)
			}
		})
	}
	for name, change := range map[string]func(*pairedIssuerAnchor){
		"first administrator":  func(v *pairedIssuerAnchor) { v.Pins.Keys[0] = key },
		"second administrator": func(v *pairedIssuerAnchor) { v.Pins.Keys[1] = key },
		"witness":              func(v *pairedIssuerAnchor) { v.Witness = key },
		"responder":            func(v *pairedIssuerAnchor) { v.ResponseKey = key },
		"inventory":            func(v *pairedIssuerAnchor) { v.Pins.Scope.Key = key; v.Expected.InventoryKey = key },
	} {
		t.Run("key overlap/"+name, func(t *testing.T) {
			v := a
			change(&v)
			_, digest, err := v.encode()
			if err != nil {
				t.Fatal(err)
			}
			c := custodian
			c.Observe = func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error) { return v, v.Pins.Scope, nil }
			denyReply(ctx, c, nonce)
			p := proof
			p.Anchor = digest
			b, err := json.Marshal(v.Pins.Scope)
			if err != nil {
				t.Fatal(err)
			}
			p.Scope = sha256.Sum256(b)
			if p.matches(v, key) {
				t.Fatal("accepted reused role key")
			}
		})
	}
	for _, name := range []string{"lost custody", "stale scope", "changed retained anchor", "cancel at second read", "wrong signer", "cancel during signing"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			c := custodian
			reads := 0
			c.Observe = func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error) {
				reads++
				v, current := a, a.Pins.Scope
				if reads == 2 {
					switch name {
					case "lost custody":
						return a, current, ErrConflict
					case "stale scope":
						current.Snapshot++
					case "changed retained anchor":
						v.RecordPin[0]++
					case "cancel at second read":
						cancel()
					}
				}
				return v, current, nil
			}
			c.Sign = func(ctx context.Context, b []byte) ([]byte, error) {
				sig, err := custodian.Sign(ctx, b)
				if name == "wrong signer" {
					sig[0] ^= 1
				}
				if name == "cancel during signing" {
					cancel()
				}
				return sig, err
			}
			denyReply(ctx, c, nonce)
		})
	}
	t.Run("bounded challenge", func(t *testing.T) {
		expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Minute))
		defer stop()
		cancelled, stop := context.WithCancel(ctx)
		stop()
		for _, invalid := range []context.Context{context.Background(), expired, cancelled} {
			refuse(invalid, auth)
			denyReply(invalid, custodian, nonce)
		}
		denyReply(ctx, custodian, [32]byte{})
	})
	t.Run("wire", func(t *testing.T) {
		p, sig, err := custodian.reply(ctx, nonce)
		if err != nil || p != proof {
			t.Fatal("wrong signed statement", err)
		}
		raw, err := json.Marshal(a.Pins.Scope)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(struct {
			Anchor, Scope [32]byte
			Installation  teardownInstallationPins
			Challenge     string
		}{pin, sha256.Sum256(raw), auth.Installation, auth.Challenge})
		if err != nil {
			t.Fatal(err)
		}
		msg := append([]byte("shapebox/teardown-paired-custody/v1\x00"), nonce[:]...)
		msg = append(msg, key[:]...)
		if !ed25519.Verify(pub, append(msg, body...), sig) {
			t.Fatal("wrong domain or body")
		}
	})
}

func TestPairedCustodyWindow(t *testing.T) {
	for _, stage := range []string{"future", "expired", "during signing", "in transit"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := challengeAnchorFixture(t)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				pub, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				key := [32]byte(pub)
				signs := 0
				c := pairedCustodian{Key: key, Observe: func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error) {
					return a, a.Pins.Scope, nil
				}, Sign: func(_ context.Context, b []byte) ([]byte, error) {
					signs++
					if stage == "during signing" {
						time.Sleep(5 * time.Minute)
					}
					return ed25519.Sign(priv, b), nil
				}}
				switch stage {
				case "future":
					a.Expected.IssuedAt++
					a.Expected.ExpiresAt++
				case "expired":
					time.Sleep(5 * time.Minute)
				case "in transit":
					auth := pairedCustodyAuthority{Key: key, Installation: a.Pins.Scope.Installation, Challenge: a.Pins.Scope.Challenge, Fetch: func(ctx context.Context, n [32]byte) (pairedCustodyProof, []byte, error) {
						proof, sig, err := c.reply(ctx, n)
						if err != nil {
							t.Fatal(err)
						}
						time.Sleep(5 * time.Minute)
						return proof, sig, nil
					}}
					scope, err := auth.source(a)(ctx)
					if err != ErrConflict || scope != (teardownReviewScope{}) || signs != 1 || ctx.Err() != nil {
						t.Fatal("expired scope after transport", err, signs)
					}
					return
				}
				proof, sig, err := c.reply(ctx, [32]byte{1})
				want := 0
				if stage == "during signing" {
					want = 1
				}
				if err != ErrConflict || proof != (pairedCustodyProof{}) || sig != nil || signs != want || ctx.Err() != nil {
					t.Fatal("custody escaped export window", err, signs)
				}
			})
		})
	}
}
