package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestUpgradeIssuerRefusesBeforeWitness(t *testing.T) {
	for _, name := range []string{"noncanonical plan", "noncanonical evidence", "node pin", "trust pin", "wrong signature", "expired", "consumed digest", "consumed ID", "spurious acknowledgement", "missing declaration", "altered declaration"} {
		t.Run(name, func(t *testing.T) {
			f, releases := archivedUpgradeFixture(t)
			key := func() ed25519.PublicKey {
				pub, _, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				return pub
			}
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Releases: releases, Witness: key()}
			calls := 0
			s.Fetch = func(context.Context, string, [32]byte) (upgradeCurrentReply, error) {
				calls++
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			w := upgradeIssuerWitness{Key: key(), Fetch: func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				return upgradeIssuerHead{}, nil, ErrRecoveryRequired
			}}
			scan := func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) {
				calls++
				return nil, ErrRecoveryRequired
			}
			switch name {
			case "node pin":
				s.NodeID = strings.Repeat("e", 32)
				if s.NodeID == f.a.NodeID {
					t.Fatal("unchanged node")
				}
			case "trust pin":
				other := newUpgradeFixture(t)
				if string(other.e.RuntimeTrust) == s.Initial.RuntimeTrust || other.a.NodeID != s.NodeID {
					t.Fatal("need different trust for the same node")
				}
				s.Initial.RuntimeTrust = string(other.e.RuntimeTrust)
			case "wrong signature":
				f.domain += "changed"
			case "consumed digest":
				f.sign(t)
				f.e.Consumed[f.b.AuthorizationSHA256] = f.a.ID
			case "consumed ID":
				f.e.Consumed[hash(nil)] = f.a.ID
			case "spurious acknowledgement":
				f.b.AcknowledgeNoAutomaticRollback = true
			case "missing declaration":
				f.e.Compat = nil
			case "altered declaration":
				f.e.Compat.Record.HelperStartWritesState = true
			}
			next := nextUpgradeFixture(t, f)
			switch name {
			case "noncanonical plan":
				next.Plan += " "
			case "noncanonical evidence":
				next.Observation += " "
			case "expired":
				next.Clock = func() time.Time { return f.a.ExpiresAt }
			}
			initial := initialUpgradeIssuerHead(s.NodeID, hash([]byte(s.Initial.Completion)))
			got, err := w.verifyNext(t.Context(), s, scan, initial, []string{}, next, hash([]byte(next.Plan)))
			if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) || calls != 0 {
				t.Fatal("unusable proposal reached a witness or scanner", got, err, calls)
			}
		})
	}
}

func TestUpgradeIssuerNext(t *testing.T) {
	for _, name := range []string{"issued", "later unused", "frozen stable", "frozen grant", "frozen certificate", "frozen historical", "missing", "different envelope", "different ID", "unreviewed", "oversized", "expired", "early rollback", "rollback", "certificate", "cancel", "changed head", "wrong archive", "prior mismatch", "noncanonical"} {
		t.Run(name, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			node, install := f.a.NodeID, f.b.FromReceiptSHA256
			journal, jkey, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, install}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, jkey, snapshot)), Proofs: []string{}}
			source := fixtureUpgradeSource(journal, jkey, node, &reply)
			source.Initial, source.Releases = f.initial, catalog
			root := initialUpgradeIssuerHead(node, install)
			prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
			r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte(journal)}
			for _, a := range catalog {
				r.publishers = append(r.publishers, [32]byte(a.Key))
			}
			f.now = f.now.Add(time.Second)
			switch name {
			case "certificate":
				f.e.CertificateExpires = f.now.Add(30 * time.Minute)
			case "frozen historical":
				f.a.ExpiresAt = f.now.Add(time.Second)
				f.e.CertificateExpires = f.now.Add(30 * time.Minute)
			case "frozen stable", "frozen grant", "frozen certificate":
				f.a.ExpiresAt = f.now.Add(2 * time.Second)
				f.e.CertificateExpires = f.now.Add(30*time.Minute + 2*time.Second)
				if name == "frozen grant" {
					f.a.ExpiresAt = f.now.Add(time.Second)
				}
				if name == "frozen certificate" {
					f.e.CertificateExpires = f.now.Add(30*time.Minute + time.Second - time.Nanosecond)
				}
			}
			next := nextUpgradeFixture(t, f)
			reviewed := hash([]byte(next.Plan))
			current := prior
			rows := []string{}
			appendRow := func(request string) {
				current.Count++
				raw := string(upgradeJSON(t, upgradeIssuerEntry{current.Count, current.Head, strings.Repeat("c", 32), hash([]byte(request)), f.sign(t)}))
				rows = append(rows, raw)
				current.Head = hash([]byte(raw))
			}
			switch name {
			case "different envelope":
				f.a.ExpiresAt = f.a.ExpiresAt.Add(-time.Second)
			case "different ID":
				f.a.ID = strings.Repeat("d", 32)
			case "unreviewed":
				reviewed = hash(nil)
			case "oversized":
				next.Observation = strings.Repeat(" ", (128<<10)+1)
			case "wrong archive":
				delete(catalog, f.b.ManifestSHA256)
			case "prior mismatch":
				root.SHA256 = hash(nil)
			case "noncanonical":
				next.Plan += " "
				reviewed = hash([]byte(next.Plan))
			}
			if name != "missing" {
				appendRow("first")
			}
			if name == "later unused" {
				f.a.ID = strings.Repeat("e", 32)
				appendRow("second")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			used := upgradeConsumption{}
			r.checkpoint = fixtureIssuerCheckpoint(t, current)
			r.observe = func(context.Context) (upgradeIssuerObservation, error) {
				calls++
				if calls == 1 && name == "early rollback" {
					f.now = f.now.Add(-time.Nanosecond)
				}
				if calls == 3 {
					switch name {
					case "expired":
						f.now = f.a.ExpiresAt
					case "rollback":
						f.now = f.now.Add(-time.Nanosecond)
					case "certificate":
						f.now = f.now.Add(time.Nanosecond)
					case "cancel":
						cancel()
					case "changed head":
						f.a.ID = strings.Repeat("e", 32)
						appendRow("second")
					}
				}
				return upgradeIssuerObservation{current, rows, used}, nil
			}
			r.sign = func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
			w := upgradeIssuerWitness{Key: pub, Fetch: r.reply}
			scan := func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) { return used, nil }
			if strings.HasPrefix(name, "frozen ") {
				synctest.Test(t, func(t *testing.T) {
					// Delay only delivery of the second valid signature. The
					// proposal clock stays fixed and the review timeout stays live.
					responses := 0
					w.Fetch = func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
						head, sig, err := r.reply(step, node, install, nonce)
						if err != nil || len(sig) != ed25519.SignatureSize {
							t.Fatal("missing signed witness reply", err)
						}
						responses++
						if responses == 2 {
							time.Sleep(time.Second)
							if upgradeReviewExpired(step) {
								t.Fatal("review timeout masked authority expiry")
							}
						}
						return head, sig, nil
					}
					if name == "frozen historical" {
						proof := upgradeHistoricalProof{f.e, f.now}
						err := w.verifyIntent(t.Context(), source, scan, root, rows, next.Plan, reviewed, proof)
						if err != nil || responses != 2 || calls != 4 || len(used) != 0 {
							t.Fatal("historical review changed with delivery delay", err, responses, calls, used)
						}
						return
					}
					got, err := w.verifyNext(t.Context(), source, scan, root, rows, next, reviewed)
					if responses != 2 || calls != 4 || len(used) != 0 {
						t.Fatal("incomplete witness review", responses, calls, used)
					}
					if name == "frozen stable" {
						if err != nil || got != (upgradeIssuerHead{current.Count, current.Head}) {
							t.Fatal("valid delayed proposal refused", got, err)
						}
					} else if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) {
						t.Fatal("expired proposal returned a head", got, err)
					}
				})
				return
			}
			got, err := w.verifyNext(ctx, source, scan, root, rows, next, reviewed)
			if len(used) != 0 {
				t.Fatal("proposal consumed")
			}
			if name == "issued" || name == "later unused" {
				if err != nil || calls != 4 || got != (upgradeIssuerHead{current.Count, current.Head}) {
					t.Fatal(got, err, calls)
				}
			} else if err == nil || got != (upgradeIssuerHead{}) {
				t.Fatal("proposal accepted", got)
			}
			if (name == "expired" || name == "rollback" || name == "certificate") && calls != 4 {
				t.Fatal("did not reach final refresh", calls)
			}
			if name == "changed head" && calls != 3 {
				t.Fatal("expected issuer drift at first read of refresh", calls)
			}
			if (name == "unreviewed" || name == "oversized") && calls != 0 {
				t.Fatal("queried issuer before checking input")
			}
		})
	}
}
