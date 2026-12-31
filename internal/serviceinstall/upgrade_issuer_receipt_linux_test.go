package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUpgradeAuthorizationReceiptLocked(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{
		"first", "earlier retry", "after rollback", "pins copied", "wrong administrator", "wrong key", "split slot",
		"other signed envelope", "wrong node", "wrong installation", "wrong class", "wrong generation", "wrong manifest",
		"wrong policy", "wrong lifetime", "substituted trust", "fork", "wrong domain", "extra newline", "expired",
		"consumed", "missing history", "lost lock", "late marker", "late replacement", "clock rollback", "late expiry", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			mode := "initial"
			if name == "after rollback" || name == "consumed" {
				mode = "after rollback"
			}
			c := newLockedCatalogFixture(t, mode)
			node := c.s.NodeID
			install := hash([]byte(c.s.Initial.Completion))
			prior := upgradeIssuerStatement{node, install, hash(c.f.e.RuntimeTrust), c.prior.Count, c.prior.SHA256}
			actor, key := strings.Repeat("a", 32), hash([]byte("original request"))
			want := upgradeAuthorizationExpectation{
				adminID: actor, requestKeySHA256: key, class: "ii", nodeID: node, installSHA256: install,
				generationSHA256: c.f.e.Generation.SHA256(), manifestSHA256: c.pin.ManifestSHA256,
				policyID: c.f.a.PolicyID, validitySeconds: 1800,
			}
			reply := string(c.raw)
			current := prior
			var records []string
			issue := func(admin, request string, raw []byte) {
				current.Count++
				row := upgradeIssuerEntry{current.Count, current.Head, admin, request, raw}
				entry := upgradeJSON(t, row)
				current.Head = hash(entry)
				records = append(records, string(entry))
			}
			if mode == "after rollback" {
				var used upgradeIssuerEntry
				if !canonicalUpgradeRecord(c.rows[0], &used) {
					t.Fatal("invalid rollback fixture")
				}
				original := hash([]byte("rolled back"))
				issue(actor, original, used.Authorization)
				if name == "consumed" {
					want.requestKeySHA256, reply = original, string(used.Authorization)
				}
			}
			firstActor := actor
			if name == "split slot" {
				firstActor = strings.Repeat("b", 32)
			}
			issue(firstActor, key, c.raw)
			// A second valid signature can cover the same requested values
			// while belonging to a different administrator or request key.
			if name == "other signed envelope" || name == "earlier retry" || name == "split slot" {
				other := *c.f
				other.a.ID = strings.Repeat("e", 32)
				second := other.sign(t)
				issue(actor, hash([]byte("another request")), second)
				if name == "other signed envelope" {
					reply = string(second)
				}
			}

			pub, signer, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			defer clear(signer)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := 0
			r := upgradeIssuerResponder{
				prior: prior, trust: c.s.Initial.RuntimeTrust, checkpoint: fixtureIssuerCheckpoint(t, current),
				key: [32]byte(pub), journal: [32]byte(c.s.Witness), publishers: [][32]byte{[32]byte(c.s.Releases[c.pin.ManifestSHA256].Key)},
				sign: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(signer, b), nil },
				observe: func(context.Context) (upgradeIssuerObservation, error) {
					reads++
					if reads == 4 {
						switch name {
						case "late marker":
							journalOK(t, os.WriteFile(c.j.pending, nil, 0600))
						case "canceled":
							cancel()
						}
					}
					return upgradeIssuerObservation{current, records, c.f.e.Consumed}, nil
				},
			}
			w := upgradeIssuerWitness{Key: pub, Fetch: r.reply}
			rows := slices.Clone(records)
			switch name {
			case "earlier retry":
				prior = current
			case "wrong administrator":
				want.adminID = strings.Repeat("f", 32)
			case "wrong key":
				want.requestKeySHA256 = hash([]byte("different"))
			case "wrong node":
				want.nodeID = strings.Repeat("b", 32)
			case "wrong installation":
				want.installSHA256 = hash([]byte("another installation"))
			case "wrong class":
				want.class = "i"
			case "wrong generation":
				want.generationSHA256 = hash(nil)
			case "wrong manifest":
				want.manifestSHA256 = hash(nil)
			case "wrong policy":
				want.policyID = strings.Repeat("b", 32)
			case "wrong lifetime":
				want.validitySeconds--
			case "substituted trust":
				prior.Trust = hash(nil)
			case "fork":
				prior.Head = hash(nil)
			case "wrong domain":
				bad := *c.f
				bad.domain = "not-the-upgrade-domain"
				reply = string(bad.sign(t))
			case "extra newline":
				reply += "\n"
			case "missing history":
				rows = nil
			}
			samples := 0
			clock := func() time.Time {
				samples++
				if name == "pins copied" && samples == 1 {
					clear(w.Key)
					clear(c.s.Witness)
					clear(c.s.Releases)
					clear(rows)
				}
				if name == "expired" {
					return c.f.a.ExpiresAt
				}
				if samples == 2 {
					switch name {
					case "lost lock":
						journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
					case "late replacement":
						path := c.j.data.Name() + "/service-install/complete.json"
						journalOK(t, exclusive(path+".new", []byte(c.s.Initial.Completion), 0600))
						journalOK(t, os.Rename(path+".new", path))
					case "clock rollback":
						return c.f.now.Add(-time.Nanosecond)
					case "late expiry":
						return c.f.a.ExpiresAt
					}
				}
				return c.f.now
			}
			err = w.compareAuthorizationReceiptLocked(ctx, c.j.data, c.s, prior, rows, want, reply, clock)
			switch name {
			case "first", "earlier retry", "after rollback", "pins copied":
				if err != nil || reads != 4 || samples != 2 {
					t.Fatal("valid issuance refused", err, reads, samples)
				}
			default:
				if err != ErrRecoveryRequired {
					t.Fatal("unconfirmed reply accepted")
				}
			}
			switch name {
			case "wrong administrator", "wrong key", "split slot", "other signed envelope", "late marker", "canceled":
				if reads != 4 {
					t.Fatal("did not exercise complete history review")
				}
			case "consumed":
				if reads != 2 {
					t.Fatal("did not reach the locked rollback journal")
				}
			case "lost lock", "late replacement", "clock rollback", "late expiry":
				if reads != 4 || samples != 2 {
					t.Fatal("did not reach the final check")
				}
			}
			if _, err := lockedUpgradeDataStamp(c.j.data); name != "lost lock" && err != nil {
				t.Fatal("borrowed lock lost")
			}
		})
	}
}
