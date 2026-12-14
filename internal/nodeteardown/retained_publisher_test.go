package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"testing"
	"time"
)

func retainedPublisherCase(t *testing.T, change func(*Plan, *Receipt)) (retainedPublisher, retainedWitnessSnapshot) {
	t.Helper()
	host, pins, o := retainedFixture(t, change)
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	verifier := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	s := retainedWitnessSnapshot{Committed: true, Pins: pins, History: o}
	for i, j := range o.Journals {
		r, err := DecodeReceipt(j.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		s.Originals = append(s.Originals, retainedOriginalFixture(t, retainedOriginalStatement{Host: host, NodeID: r.CP.NodeID, InstallPlanSHA256: r.Install.PlanDigest, Prefix: pins[:i+1], Report: VerifyReport{Status: StatusVerified, Checked: 11, Problems: []string{}}}, verifier))
	}
	p := retainedPublisher{host: host, prior: slices.Clone(pins[:1]), key: [32]byte(signer.Public().(ed25519.PublicKey)), verifier: [32]byte(verifier.Public().(ed25519.PublicKey)), sign: func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(signer, msg), nil }}
	return p, s
}

func TestRetainedPublisher(t *testing.T) {
	for _, name := range []string{"advance", "same successor retry", "pending other successor", "publisher ahead", "lost checkpoint", "checkpoint unavailable", "prior shortened", "original missing", "proposal uncommitted", "original changed", "changed journal", "shared key", "checkpoint unchanged", "cancel after checkpoint", "history unchanged", "changed caller input"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			p, s := retainedPublisherCase(t, nil)
			next := slices.Clone(s.Pins)
			head, checkpoint := slices.Clone(p.prior), slices.Clone(p.prior)
			var writes []string
			store := func(row *[]retainedPin, role string) retainedPublicationStore {
				return retainedPublicationStore{read: func(c context.Context, h Host) ([]retainedPin, error) {
					if h != p.host || c != ctx {
						t.Fatal("wrong publication scope")
					}
					if name == "checkpoint unavailable" && role == "checkpoint" {
						return *row, context.Canceled
					}
					if name == "changed caller input" {
						s.Pins[1] = retainedPin{}
						p.prior[0] = retainedPin{}
					}
					return *row, nil
				}, appendOne: func(c context.Context, h Host, prior []retainedPin, pin retainedPin) error {
					if c != ctx || h != p.host || !slices.Equal(*row, prior) || pin != next[1] {
						t.Fatal("unexpected append")
					}
					writes = append(writes, role)
					if name != role+" unchanged" {
						*row = append(*row, pin)
					}
					if name == "cancel after checkpoint" && role == "checkpoint" {
						cancel()
					}
					return nil
				}}
			}
			p.checkpoint, p.history = store(&checkpoint, "checkpoint"), store(&head, "history")
			var want []string
			success := false
			switch name {
			case "advance", "changed caller input":
				want = []string{"checkpoint", "history"}
				success = true
			case "same successor retry":
				head, checkpoint = next, next
				success = true
			case "pending other successor":
				_, fork := retainedPublisherCase(t, func(p *Plan, r *Receipt) { p.CP.NodeID = "other"; r.CP = p.CP })
				if retainedVerifiedBody(ctx, p.host, p.verifier, fork) == nil || slices.Equal(next, fork.Pins) {
					t.Fatal("invalid competing history")
				}
				checkpoint = fork.Pins
			case "publisher ahead":
				head = next
			case "lost checkpoint":
				checkpoint = nil
			case "prior shortened":
				p.prior = nil
			case "original missing":
				s.Originals = s.Originals[:1]
			case "proposal uncommitted":
				s.Committed = false
			case "original changed":
				s.Originals[1].Signature[0] ^= 1
			case "changed journal":
				s.History.Journals[1].Receipt[0] ^= 1
			case "shared key":
				p.key = p.verifier
			case "checkpoint unchanged", "cancel after checkpoint":
				want = []string{"checkpoint"}
			case "history unchanged":
				want = []string{"checkpoint", "history"}
			}
			err := p.publish(ctx, s)
			if (err == nil) != success || !slices.Equal(want, writes) || success && (!slices.Equal(head, next) || !slices.Equal(checkpoint, next)) {
				t.Fatalf("publish error %v writes %v", err, writes)
			}
		})
	}
}

func TestRetainedPublisherRollback(t *testing.T) {
	for _, name := range []string{"current", "history rollback", "checkpoint rollback", "both below pin", "history changed during signing", "new checkpoint during signing", "wrong signer", "lost signer", "deadline absent", "cancel during signing", "wrong host", "missing nonce"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			p, s := retainedPublisherCase(t, nil)
			head, checkpoint := slices.Clone(s.Pins), slices.Clone(s.Pins)
			p.checkpoint.read = func(context.Context, Host) ([]retainedPin, error) { return checkpoint, nil }
			p.history.read = func(context.Context, Host) ([]retainedPin, error) { return head, nil }
			sign := p.sign
			p.sign = func(c context.Context, msg []byte) ([]byte, error) {
				sig, err := sign(c, msg)
				switch name {
				case "wrong signer":
					sig[0] ^= 1
				case "lost signer":
					return sig, context.Canceled
				case "cancel during signing":
					cancel()
				case "history changed during signing":
					head = head[:1]
				case "new checkpoint during signing":
					checkpoint[1].ReceiptSHA256 = FileSHA256([]byte("fork"))
				}
				return sig, err
			}
			h, n := p.host, [32]byte{1}
			switch name {
			case "deadline absent":
				ctx = context.Background()
			case "history rollback":
				head = head[:1]
			case "checkpoint rollback":
				checkpoint = checkpoint[:1]
			case "both below pin":
				head, checkpoint, p.prior = head[:1], checkpoint[:1], s.Pins
			case "wrong host":
				h.DataInode++
			case "missing nonce":
				n = [32]byte{}
			}
			if name == "current" {
				w := retainedWitness{key: p.key[:], fetch: p.reply}
				if !slices.Equal(w.challenge(ctx, h, retainedPublisherDomain), s.Pins) {
					t.Fatal("current head refused")
				}
			} else if body, sig, err := p.reply(ctx, h, n); err != errRetainedWitness || body != nil || sig != nil {
				t.Fatal("returned unconfirmed head")
			}
		})
	}
}
