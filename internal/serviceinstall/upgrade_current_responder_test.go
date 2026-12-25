package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func fixtureCurrentResponder(source upgradeCurrentSource, key ed25519.PrivateKey, head *upgradeCurrentReply, scan upgradeScanner) upgradeCurrentResponder {
	source.Fetch = nil
	return upgradeCurrentResponder{
		catalog: source, issuer: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey), latest: head.digest(), scan: scan,
		observe: func(context.Context) (upgradeCurrentReply, error) { return *head, nil },
		sign:    func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(key, msg), nil },
	}
}

func requireCurrentRefusal(t *testing.T, ctx context.Context, r upgradeCurrentResponder, node string, nonce [32]byte) {
	t.Helper()
	got, err := r.reply(ctx, node, nonce)
	if !errors.Is(err, ErrRecoveryRequired) || got.Envelope != "" || got.Proofs != nil || got.Signature != nil {
		t.Fatalf("expected refusal with no reply, got %v", err)
	}
}

func TestUpgradeCurrentResponder(t *testing.T) {
	f, releases := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	node := f.a.NodeID
	snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
	head := upgradeCurrentReply{
		Envelope: string(signUpgradeSnapshot(t, key, snapshot)),
		Proofs:   []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))},
	}
	catalog := upgradeCurrentSource{NodeID: node, Witness: pub, Initial: f.initial, Releases: releases}
	scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		a, err := verify(records)
		return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, err
	}
	nonce := [32]byte{2}
	for _, name := range []string{"issuer_witness", "issuer_execution", "issuer_length", "unused_witness", "unused_issuer", "unused_execution", "oversized_key", "excess_entries"} {
		t.Run(name, func(t *testing.T) {
			r := fixtureCurrentResponder(catalog, key, &head, scan)
			r.catalog.Releases = maps.Clone(releases)
			r.observe = func(context.Context) (upgradeCurrentReply, error) {
				t.Fatal("invalid catalog reached observation")
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			unused := releases[catalog.Initial.ManifestSHA256]
			execution := f.key.Public().(ed25519.PublicKey)
			switch name {
			case "issuer_witness":
				r.issuer = pub
			case "issuer_execution":
				r.issuer = execution
			case "issuer_length":
				r.issuer = append(slices.Clone(r.issuer), 1)
			case "unused_witness":
				unused.Key = pub
			case "unused_issuer":
				unused.Key = r.issuer
			case "unused_execution":
				unused.Key = execution
			case "oversized_key":
				unused.Key = append(slices.Clone(unused.Key), 1)
			case "excess_entries":
				for i := 0; len(r.catalog.Releases) <= maxUpgradeCatalogEntries; i++ {
					r.catalog.Releases[fmt.Sprintf("%064x", i)] = unused
				}
			}
			r.catalog.Releases[hash(nil)] = unused
			requireCurrentRefusal(t, t.Context(), r, node, nonce)
		})
	}

	for _, name := range []string{"node", "nonce", "pin", "missing", "oversized", "signature", "snapshot", "installation", "unverified", "proof", "signer", "canceled", "drift", "second_scan"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := head
			h.Proofs = slices.Clone(h.Proofs)
			r := fixtureCurrentResponder(catalog, key, &h, scan)
			id, challenge := node, nonce
			signed := false
			r.sign = func(_ context.Context, msg []byte) ([]byte, error) {
				signed = true
				switch name {
				case "signer":
					msg[0] ^= 1
				case "canceled":
					cancel()
				case "drift":
					h.Proofs[0] += " "
				case "second_scan":
				default:
					t.Fatalf("unexpected signing for %s", name)
				}
				return ed25519.Sign(key, msg), nil
			}
			switch name {
			case "node":
				id = node + "x"
			case "nonce":
				challenge = [32]byte{}
			case "pin":
				r.latest = hash(nil)
			case "missing":
				h.Proofs = nil
			case "oversized":
				h.Proofs[0] = strings.Repeat("x", 128<<10+1)
			case "signature":
				h.Signature = []byte{1}
			case "snapshot":
				_, other, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				h.Envelope = string(signUpgradeSnapshot(t, other, snapshot))
			case "installation":
				r.catalog.Initial.Completion += " "
			case "unverified":
				r.scan = func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) {
					return upgradeConsumption{f.b.AuthorizationSHA256: f.a.ID}, nil
				}
			case "proof":
				h.Proofs[0] += " "
			case "second_scan":
				r.scan = func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
					if signed {
						return nil, ErrRecoveryRequired
					}
					return scan(s, verify)
				}
			}
			if name != "pin" {
				r.latest = h.digest()
			}
			requireCurrentRefusal(t, ctx, r, id, challenge)
			if signed != slices.Contains([]string{"signer", "canceled", "drift", "second_scan"}, name) {
				t.Fatal("incorrect refusal phase")
			}
		})
	}
}
