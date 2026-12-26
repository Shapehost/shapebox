package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestColdSuccessorCustody(t *testing.T) {
	a := challengeAnchorFixture(t)
	r := a.Expected
	approved := approvedTeardownExport{
		pins: a.Pins, inventory: r.ExportSHA256, approval: r.ApprovalSHA256,
		qualification: r.QualificationReceiptSHA256, issued: r.IssuedAt, expires: r.ExpiresAt,
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	key := [32]byte(pub)
	w := coldSuccessorCustodian{
		key: key, witness: a.Witness,
		observe: func(context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error) {
			return a.Pins, r, nil
		},
		sign: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil },
	}
	auth := coldSuccessorCustody{key: key, fetch: w.reply}
	refuse := func(t *testing.T, step context.Context, c coldSuccessorCustody, export *approvedTeardownExport, witness [32]byte) {
		t.Helper()
		if got, err := c.resolve(step, export, witness); err != ErrConflict || got != (teardownAssignmentAnchor{}) {
			t.Fatal("released unverified successor", err)
		}
	}
	t.Run("fresh", func(t *testing.T) {
		var previous [32]byte
		reads, signs := 0, 0
		c := w
		c.observe = func(step context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error) {
			reads++
			return w.observe(step)
		}
		c.sign = func(step context.Context, body []byte) ([]byte, error) {
			if reads != 2*signs+1 {
				t.Fatal("signature outside custody reads")
			}
			signs++
			return w.sign(step, body)
		}
		client := auth
		client.fetch = func(step context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			if nonce == [32]byte{} || nonce == previous {
				t.Fatal("missing fresh challenge")
			}
			previous = nonce
			return c.reply(step, nonce)
		}
		for range 2 {
			if got, err := client.resolve(ctx, &approved, a.Witness); err != nil || got != r.Successor {
				t.Fatal("failed current handoff", err)
			}
		}
		if reads != 4 || signs != 2 {
			t.Fatal("incomplete observations", reads, signs)
		}
	})
	t.Run("wire", func(t *testing.T) {
		nonce := [32]byte{1}
		head, sig, err := w.reply(ctx, nonce)
		if err != nil || head != r.Successor {
			t.Fatal("missing successor", err)
		}
		raw, err := json.Marshal(a.Pins)
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(raw)
		msg, err := r.Message(nonce)
		if err != nil {
			t.Fatal(err)
		}
		body := bytes.Join([][]byte{[]byte("shapebox/teardown-cold-successor-custody/v1\x00"), key[:], a.Witness[:], pin[:], msg}, nil)
		if !ed25519.Verify(pub, body, sig) {
			t.Fatal("wrong signed custody projection")
		}
	})
	t.Run("admission", func(t *testing.T) {
		client := auth
		client.fetch = func(context.Context, [32]byte) (teardownAssignmentAnchor, []byte, error) {
			t.Fatal("invalid review contacted custodian")
			return teardownAssignmentAnchor{}, nil, ErrConflict
		}
		refuse(t, ctx, client, nil, a.Witness)
		refuse(t, t.Context(), client, &approved, a.Witness)
		stopped, stop := context.WithCancel(ctx)
		stop()
		refuse(t, stopped, client, &approved, a.Witness)
		for _, k := range [][32]byte{{}, a.Witness, a.Pins.Scope.Key, a.Pins.Keys[0], a.Pins.Keys[1]} {
			client.key = k
			refuse(t, ctx, client, &approved, a.Witness)
		}
	})
	for _, name := range []string{"installation", "approver", "predecessor", "inventory", "approval", "qualification", "witness", "window"} {
		t.Run(name, func(t *testing.T) {
			other, witness := approved, a.Witness
			digest := strings.Repeat("d", 64)
			switch name {
			case "installation":
				other.pins.Scope.Installation.DataIdentity[0] ^= 1
			case "approver":
				other.pins.Keys[0][1] ^= 1
			case "predecessor":
				other.pins.Tip.Hash[0] ^= 1
			case "inventory":
				other.inventory = digest
			case "approval":
				other.approval = digest
			case "qualification":
				other.qualification = digest
			case "witness":
				witness[1] ^= 1
			case "window":
				other.expires--
			}
			refuse(t, ctx, auth, &other, witness)
		})
	}
	for _, name := range []string{"replay", "substitution", "wrong_domain", "short_signature", "late_reply", "unavailable"} {
		t.Run(name, func(t *testing.T) {
			step, stop := context.WithCancel(ctx)
			defer stop()
			client := auth
			client.fetch = func(ctx context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
				if name == "replay" {
					nonce[0] ^= 1
				}
				head, sig, err := w.reply(ctx, nonce)
				if err != nil {
					t.Fatal(err)
				}
				switch name {
				case "substitution":
					head.Hash[1] ^= 1
				case "wrong_domain":
					msg, err := r.Message(nonce)
					if err != nil {
						t.Fatal(err)
					}
					sig = ed25519.Sign(priv, msg)
				case "short_signature":
					sig = sig[:len(sig)-1]
				case "late_reply":
					stop()
				case "unavailable":
					err = ErrConflict
				}
				return head, sig, err
			}
			refuse(t, step, client, &approved, a.Witness)
		})
	}
	for _, name := range []string{"zero_nonce", "gap", "same_hash", "changed_pins", "changed_observation", "wrong_signer", "late_signature"} {
		t.Run(name, func(t *testing.T) {
			step, stop := context.WithCancel(ctx)
			defer stop()
			nonce := [32]byte{1}
			if name == "zero_nonce" {
				nonce = [32]byte{}
			}
			c := w
			reads, signs := 0, 0
			c.observe = func(context.Context) (teardownExportPins, teardownproof.PairedRevalidation, error) {
				reads++
				p, current := a.Pins, r
				switch name {
				case "gap":
					current.Successor.Seq++
				case "same_hash":
					current.Successor.Hash = p.Tip.Hash
				case "changed_pins":
					if reads == 2 {
						p.Scope.Installation.Enrollment[1] ^= 1
					}
				case "changed_observation":
					if reads == 2 {
						current.Successor.Hash[1] ^= 1
					}
				}
				return p, current, nil
			}
			c.sign = func(ctx context.Context, body []byte) ([]byte, error) {
				signs++
				if name == "late_signature" {
					stop()
				}
				if name == "wrong_signer" {
					return make([]byte, ed25519.SignatureSize), nil
				}
				return w.sign(ctx, body)
			}
			if head, sig, err := c.reply(step, nonce); err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
				t.Fatal("returned unverified signed custody material", err)
			}
			if (name == "zero_nonce" || name == "gap" || name == "same_hash") && signs != 0 {
				t.Fatal("signed invalid successor")
			}
			if (name == "changed_pins" || name == "changed_observation") && (reads != 2 || signs != 1) {
				t.Fatal("missing post-signature review")
			}
		})
	}
}
