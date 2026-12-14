package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestUpgradeIssuerNext(t *testing.T) {
	for _, name := range []string{"issued", "later unused", "missing", "different envelope", "different ID", "unreviewed", "oversized", "expired", "early rollback", "rollback", "certificate", "cancel", "changed head", "wrong archive", "prior mismatch", "noncanonical"} {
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
			if name == "certificate" {
				f.e.CertificateExpires = f.now.Add(30 * time.Minute)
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
