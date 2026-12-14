package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
)

type issuerPublicationFixture struct {
	Prior, Next upgradeIssuerStatement
	Trust, Row  string
}

func publicationFixture(t *testing.T) issuerPublicationFixture {
	t.Helper()
	return publicationWithGrant(t, newUpgradeFixture(t))
}

func publicationWithGrant(t *testing.T, f *upgradeFixture) issuerPublicationFixture {
	t.Helper()
	node, install := f.a.NodeID, f.e.HeadReceiptSHA256
	prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, initialUpgradeIssuerHead(node, install).SHA256}
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prior.Head, strings.Repeat("c", 32), hash([]byte("original")), f.sign(t)}))
	next := prior
	next.Count, next.Head = 1, hash([]byte(row))
	return issuerPublicationFixture{prior, next, string(f.e.RuntimeTrust), row}
}

func (f issuerPublicationFixture) publisher(t *testing.T) upgradeIssuerPublication {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return upgradeIssuerPublication{prior: f.Prior, trust: f.Trust, key: [32]byte(pub), sign: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }}
}

func TestUpgradeIssuerPublication(t *testing.T) {
	f := publicationFixture(t)
	for _, tc := range []struct {
		name              string
		reserves, commits int
		ok                bool
	}{
		{"first", 1, 1, true}, {"resume", 0, 1, true}, {"ack lost", 0, 0, true},
		{"wrong trust", 0, 0, false}, {"wrong prior", 0, 0, false}, {"wrong reviewed head", 0, 0, false}, {"corrupt row", 0, 0, false}, {"gap", 0, 0, false},
		{"history failure", 0, 0, false}, {"checkpoint failure", 0, 0, false}, {"checkpoint behind", 0, 0, false},
		{"reserve failure", 1, 0, false}, {"reserve disappeared", 1, 0, false}, {"canceled after reserve", 1, 0, false},
		{"commit failure", 1, 1, false}, {"commit disappeared", 1, 1, false}, {"corrupt history", 1, 1, false}, {"lost checkpoint", 1, 1, false}, {"canceled after commit", 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := f.publisher(t)
			checkpoint, history, next := f.Prior, f.Prior, f.Next
			rows := []string{f.Row}
			switch tc.name {
			case "resume":
				checkpoint = next
			case "ack lost":
				checkpoint, history = next, next
			case "checkpoint behind":
				history = next
			case "wrong trust":
				p.trust += " "
			case "wrong prior":
				p.prior.Head = hash(nil)
			case "wrong reviewed head":
				next.Head = hash(nil)
			case "corrupt row":
				rows[0] += " "
				next.Head = hash([]byte(rows[0]))
			case "gap":
				next.Count++
			}
			reserves, commits := 0, 0
			p.checkpoint = func(context.Context) (upgradeIssuerStatement, error) {
				if tc.name == "checkpoint failure" {
					return checkpoint, ErrRecoveryRequired
				}
				return checkpoint, nil
			}
			p.history = func(context.Context) (upgradeIssuerStatement, []string, error) {
				if tc.name == "history failure" {
					return history, []string{}, ErrRecoveryRequired
				}
				if history == f.Next {
					if tc.name == "corrupt history" {
						return history, []string{f.Row + " "}, nil
					}
					return history, []string{f.Row}, nil
				}
				return history, []string{}, nil
			}
			p.reserve = func(_ context.Context, prior, next upgradeIssuerStatement) error {
				reserves++
				if prior != checkpoint || next != f.Next {
					t.Fatal("unexpected reservation")
				}
				rows[0] = "changed after review"
				if tc.name != "reserve disappeared" {
					checkpoint = next
				}
				if tc.name == "reserve failure" {
					return ErrRecoveryRequired
				}
				if tc.name == "canceled after reserve" {
					cancel()
				}
				return nil
			}
			p.commit = func(_ context.Context, prior upgradeIssuerStatement, row string) error {
				commits++
				if checkpoint != f.Next || prior != history || row != f.Row {
					t.Fatal("unexpected commit")
				}
				if tc.name != "commit disappeared" {
					history = f.Next
				}
				if tc.name == "commit failure" {
					return ErrRecoveryRequired
				}
				if tc.name == "lost checkpoint" {
					checkpoint = f.Prior
				}
				if tc.name == "canceled after commit" {
					cancel()
				}
				return nil
			}
			err := p.publish(ctx, next, rows)
			if (err == nil) != tc.ok || reserves != tc.reserves || commits != tc.commits {
				t.Fatal(err, reserves, commits)
			}
		})
	}
}

func TestUpgradeIssuerPublicationReply(t *testing.T) {
	f := publicationFixture(t)
	for _, name := range []string{"stable", "checkpoint changes", "history changes", "signer error", "altered signature", "no history", "stale prefix", "wrong scope", "zero challenge", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := f.publisher(t)
			checkpoint, history := f.Next, f.Next
			p.checkpoint = func(context.Context) (upgradeIssuerStatement, error) { return checkpoint, nil }
			p.history = func(context.Context) (upgradeIssuerStatement, []string, error) {
				if history == f.Prior {
					return history, []string{}, nil
				}
				return history, []string{f.Row}, nil
			}
			node, nonce := f.Prior.NodeID, [32]byte{4}
			switch name {
			case "no history":
				p.history = nil
			case "stale prefix":
				p.prior = f.Next
				checkpoint, history = f.Prior, f.Prior
			case "wrong scope":
				node = "wrong"
			case "zero challenge":
				nonce = [32]byte{}
			}
			sign := p.sign
			p.sign = func(c context.Context, msg []byte) ([]byte, error) {
				sig, err := sign(c, msg)
				switch name {
				case "checkpoint changes":
					checkpoint = f.Prior
				case "history changes":
					history = f.Prior
				case "signer error":
					err = ErrRecoveryRequired
				case "altered signature":
					sig[0] ^= 1
				case "canceled":
					cancel()
				}
				return sig, err
			}
			h, sig, err := p.reply(ctx, node, f.Prior.Installation, nonce)
			if name == "stable" {
				if err != nil || len(sig) != ed25519.SignatureSize || h != (upgradeIssuerHead{1, f.Next.Head}) {
					t.Fatal("stable publication refused")
				}
			} else if err != ErrRecoveryRequired || sig != nil || h != (upgradeIssuerHead{}) {
				t.Fatal("released unconfirmed answer")
			}
		})
	}
}
