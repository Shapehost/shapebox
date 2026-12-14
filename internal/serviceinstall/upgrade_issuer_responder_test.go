package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestUpgradeIssuerResponder(t *testing.T) {
	f := newUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.e.HeadReceiptSHA256
	root := initialUpgradeIssuerHead(node, install)
	prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
	auth := f.sign(t)
	row := upgradeIssuerEntry{1, root.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}
	raw := string(upgradeJSON(t, row))
	current := prior
	current.Count, current.Head = 1, hash([]byte(raw))
	for _, name := range []string{
		"stable", "empty", "retained tip", "reused signer buffer", "wrong node", "wrong install", "empty challenge",
		"execution key", "retired key", "publisher key", "journal key", "no publisher pins", "trust digest",
		"other observed node", "other observed install", "other observed trust", "untrusted prefix", "forged signature",
		"omitted rows", "missing scan", "wrong consumption", "missing current head", "source unavailable",
		"signing failure", "signed other bytes", "changed tip", "changed journal", "lost history",
		"delayed first read", "late signature", "delayed refresh", "canceled", "review ceiling",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if name != "review ceiling" {
					ctx = delayedUpgradeTimer{ctx, time.Now().Add(time.Second)}
				}
				n, i, nonce := node, install, [32]byte{1}
				r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte{1}, publishers: [][32]byte{{2}}}
				o := upgradeIssuerObservation{current, []string{raw}, upgradeConsumption{hash(auth): f.a.ID}}
				r.checkpoint = fixtureIssuerCheckpoint(t, current)
				var signature []byte
				reads, signs := 0, 0
				r.observe = func(c context.Context) (upgradeIssuerObservation, error) {
					reads++
					if end, ok := c.Deadline(); !ok || end.After(time.Now().Add(30*time.Second)) {
						t.Fatal("unbounded review")
					}
					switch name {
					case "source unavailable":
						return o, ErrRecoveryRequired
					case "delayed first read":
						time.Sleep(time.Second)
					case "review ceiling":
						time.Sleep(30 * time.Second)
					}
					if reads == 2 {
						switch name {
						case "reused signer buffer":
							clear(signature)
						case "changed tip":
							o = upgradeIssuerObservation{prior, []string{}, upgradeConsumption{}}
						case "changed journal":
							clear(o.used)
						case "lost history":
							o.rows[0] += "\n"
						case "delayed refresh":
							time.Sleep(time.Second)
						}
					}
					return o, nil
				}
				r.sign = func(c context.Context, message []byte) ([]byte, error) {
					signs++
					if reads != 1 || signs != 1 || c.Err() != nil {
						t.Fatal("unexpected signing request")
					}
					switch name {
					case "signing failure":
						return nil, ErrRecoveryRequired
					case "signed other bytes":
						message[0] ^= 1
					case "late signature":
						time.Sleep(time.Second)
					case "canceled":
						cancel()
					}
					signature = ed25519.Sign(key, message)
					clear(message)
					return signature, nil
				}
				wantReads, wantSigns := 0, 0
				switch name {
				case "stable", "empty", "retained tip", "reused signer buffer":
					if name == "empty" {
						r.checkpoint = fixtureIssuerCheckpoint(t, prior)
						o = upgradeIssuerObservation{prior, []string{}, upgradeConsumption{}}
					} else if name == "retained tip" {
						r.prior = current
					}
					w := upgradeIssuerWitness{Key: pub, Fetch: r.reply}
					got, err := w.current(ctx, node, install, prior.Trust)
					if err != nil || got != (upgradeIssuerHead{o.current.Count, o.current.Head}) || reads != 2 || signs != 1 {
						t.Fatal("witness refused stable history", err, reads, signs)
					}
					return
				case "wrong node":
					n = strings.Repeat("d", 32)
				case "wrong install":
					i = hash(nil)
				case "empty challenge":
					nonce = [32]byte{}
				case "execution key":
					r.key = [32]byte(f.key.Public().(ed25519.PublicKey))
				case "retired key":
					encode := base64.RawURLEncoding.EncodeToString
					r.trust = string(upgradeJSON(t, runtimeTrustDocument{NodeID: node, PublicKey: encode(f.key.Public().(ed25519.PublicKey)), RetiredPublicKeys: []string{encode(pub)}}))
					r.prior.Trust = hash([]byte(r.trust))
				case "publisher key":
					r.publishers[0] = r.key
				case "journal key":
					r.journal = r.key
				case "no publisher pins":
					r.publishers = nil
				case "trust digest":
					r.trust += "\n"
				case "signing failure", "signed other bytes", "late signature", "canceled":
					wantReads, wantSigns = 1, 1
				case "changed tip", "changed journal", "lost history", "delayed refresh":
					wantReads, wantSigns = 2, 1
				default:
					wantReads = 1
					switch name {
					case "other observed node":
						o.current.NodeID = strings.Repeat("e", 32)
					case "other observed install":
						o.current.Installation = hash(nil)
					case "other observed trust":
						o.current.Trust = hash(nil)
					case "untrusted prefix":
						r.prior.Head = hash(nil)
					case "forged signature":
						other := *f
						other.domain = "wrong"
						altered := row
						altered.Authorization = other.sign(t)
						o.rows[0] = string(upgradeJSON(t, altered))
						o.current.Head = hash([]byte(o.rows[0]))
						o.used = upgradeConsumption{}
					case "omitted rows":
						o.rows = nil
					case "missing scan":
						o.used = nil
					case "wrong consumption":
						o.used[hash(auth)] = strings.Repeat("f", 32)
					case "missing current head":
						o.current.Head = ""
					}
				}
				got, sig, err := r.reply(ctx, n, i, nonce)
				if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) || sig != nil || reads != wantReads || signs != wantSigns {
					t.Fatalf("want empty refusal after %d reads and %d signs, got %d and %d err %v", wantReads, wantSigns, reads, signs, err)
				}
			})
		})
	}
}

func TestUpgradeIssuerResponderJournalReview(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	journal, journalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, hash([]byte(records["receipt.json"]))}
	inventory := upgradeCurrentReply{
		Envelope: string(signUpgradeSnapshot(t, journalKey, snapshot)),
		Proofs:   []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))},
	}
	source := fixtureUpgradeSource(journal, journalKey, node, &inventory)
	source.Initial, source.Releases = f.initial, catalog
	root := initialUpgradeIssuerHead(node, install)
	prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
	auth := f.sign(t)
	row := upgradeIssuerEntry{1, root.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}
	raw := string(upgradeJSON(t, row))
	current := upgradeIssuerStatement{node, install, prior.Trust, 1, hash([]byte(raw))}
	r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte(journal)}
	for _, archive := range catalog {
		r.publishers = append(r.publishers, [32]byte(archive.Key))
	}
	r.checkpoint = fixtureIssuerCheckpoint(t, current)
	reads, signs, scans := 0, 0, 0
	r.observe = func(context.Context) (upgradeIssuerObservation, error) {
		reads++
		return upgradeIssuerObservation{current, []string{raw}, upgradeConsumption{hash(auth): f.a.ID}}, nil
	}
	r.sign = func(_ context.Context, message []byte) ([]byte, error) {
		signs++
		return ed25519.Sign(key, message), nil
	}
	scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		scans++
		if reads != 2 || signs != 1 {
			t.Fatal("expected a witnessed head before the journal scan")
		}
		attempt, err := verify(records)
		if err != nil {
			return nil, err
		}
		return upgradeConsumption{attempt.Intent.AuthorizationSHA256: attempt.AuthorizationID}, nil
	}
	w := upgradeIssuerWitness{Key: pub, Fetch: r.reply}
	got, err := w.verify(t.Context(), source, scan, root, []string{raw})
	if err != nil || got != (upgradeIssuerHead{1, current.Head}) || scans != 1 || reads != 4 || signs != 2 {
		t.Fatal("unexpected review result", err, scans, reads, signs)
	}
}

func TestUpgradeIssuerResponderExpiredRead(t *testing.T) {
	// Model an earlier caller deadline reached while checking pins or
	// verifying the signature, before the cancellation timer is delivered.
	ctx := delayedUpgradeTimer{t.Context(), time.Now().Add(-time.Second)}
	r := upgradeIssuerResponder{
		observe: func(context.Context) (upgradeIssuerObservation, error) {
			t.Fatal("started an observation after the review deadline")
			return upgradeIssuerObservation{}, nil
		},
	}
	if _, err := r.read(ctx); err != ErrRecoveryRequired {
		t.Fatal("expired review", err)
	}
}

func TestUpgradeIssuerResponderPublisherDeadline(t *testing.T) {
	f := newUpgradeFixture(t)
	r := upgradeIssuerResponder{
		prior: upgradeIssuerStatement{NodeID: f.a.NodeID, Trust: hash(f.e.RuntimeTrust)},
		trust: string(f.e.RuntimeTrust), key: [32]byte{1}, journal: [32]byte{2},
		publishers: [][32]byte{{3}, {4}},
	}
	if !r.independent(t.Context()) {
		t.Fatal("valid independent publisher pins refused")
	}
	if r.independent(delayedUpgradeTimer{t.Context(), time.Now().Add(-time.Second)}) {
		t.Fatal("publisher checks accepted past the deadline")
	}
}
