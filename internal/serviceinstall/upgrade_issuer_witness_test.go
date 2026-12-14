package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestUpgradeIssuerWitness(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	generate := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	inventory, inventoryKey := generate()
	pub, key := generate()
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, hash([]byte(records["receipt.json"]))}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, inventoryKey, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
	source := fixtureUpgradeSource(inventory, inventoryKey, node, &reply)
	source.Initial = f.initial
	source.Releases = catalog
	prior := initialUpgradeIssuerHead(node, install)
	row := upgradeIssuerEntry{1, prior.SHA256, strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)}
	raw := string(upgradeJSON(t, row))
	head := upgradeIssuerHead{1, hash([]byte(raw))}
	check := func(t *testing.T, name string) {
		s, pin, rows := source, prior, []string{raw}
		w := upgradeIssuerWitness{Key: bytes.Clone(pub)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls, scans int
		var first [32]byte
		var firstSig []byte
		w.Fetch = func(got context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
			calls++
			if deadline, ok := got.Deadline(); !ok || time.Until(deadline) > 30*time.Second || n != node || i != install || nonce == first {
				t.Fatal("bad challenge")
			}
			h, k, digest := head, key, hash(f.e.RuntimeTrust)
			switch name {
			case "changed head":
				if calls == 2 {
					h.SHA256 = hash(nil)
				}
			case "changed count":
				if calls == 2 {
					h.Count++
				}
			case "wrong node":
				n = strings.Repeat("b", 32)
			case "wrong install":
				i = hash(nil)
			case "wrong trust":
				digest = hash(nil)
			case "wrong signer":
				k = inventoryKey
			case "unavailable":
				return h, nil, errors.New("unavailable")
			case "replay":
				if calls == 2 {
					return h, firstSig, nil
				}
			case "replace pin":
				copy(w.Key, inventory)
				k = inventoryKey
			case "canceled":
				if calls == 2 {
					cancel()
				}
			case "late first", "late second":
				if calls == 1 && name == "late first" || calls == 2 && name == "late second" {
					time.Sleep(time.Second)
				}
			case "review cap":
				time.Sleep(30 * time.Second)
			case "omitted consumed grant", "empty":
				h = prior
			}
			msg := append([]byte("linux_node_service_upgrade_issuer_current/v1\x00"), nonce[:]...)
			msg = fmt.Appendf(msg, `{"node_id":%q,"install_receipt_sha256":%q,"runtime_trust_sha256":%q,"count":%d,"head_sha256":%q}`, n, i, digest, h.Count, h.SHA256)
			sig := ed25519.Sign(k, msg)
			if calls == 1 {
				first, firstSig = nonce, sig
			}
			return h, sig, nil
		}
		switch name {
		case "active key":
			w.Key = f.key.Public().(ed25519.PublicKey)
		case "retired key":
			s.Initial.RuntimeTrust = string(upgradeJSON(t, runtimeTrustDocument{NodeID: node, PublicKey: base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), RetiredPublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}))
		case "inventory witness":
			w.Key = inventory
		case "publisher":
			s.Releases = maps.Clone(catalog)
			s.Releases[hash(nil)] = upgradeReleaseArchive{Key: pub}
		case "untrusted prior":
			pin.SHA256 = hash(nil)
		case "empty":
			start := snapshot
			start.HeadSHA256 = install
			empty := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, inventoryKey, start)), Proofs: []string{}}
			s.Fetch = fixtureUpgradeSource(inventory, inventoryKey, node, &empty).Fetch
			rows = []string{}
		case "omitted consumed grant":
			rows = []string{}
		case "rewritten history":
			rows[0] += "\n"
		case "late first", "late second":
			ctx = delayedUpgradeTimer{ctx, time.Now().Add(time.Second)}
		}
		scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			scans++
			if name == "empty" {
				return upgradeConsumption{}, nil
			}
			if name == "failed scan" {
				return nil, ErrRecoveryRequired
			}
			if name == "report ignored first" {
				_, _ = verify(nil)
			}
			a, err := verify(records)
			if name == "report ignored last" {
				_, _ = verify(records)
			}
			if err != nil {
				return nil, err
			}
			return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
		}
		if strings.HasPrefix(name, "report ") {
			body := []byte(fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q,"receipt_sha256":%q,"outcome":"completed"}`, hash(row.Authorization), hash([]byte(records["plan.json"])), snapshot.HeadSHA256))
			n := node
			switch name {
			case "report reporter":
				n = strings.Repeat("e", 32)
			case "report plan":
				body = bytes.Replace(body, []byte(hash([]byte(records["plan.json"]))), []byte(hash(nil)), 1)
			case "report receipt":
				body = bytes.Replace(body, []byte(snapshot.HeadSHA256), []byte(hash(nil)), 1)
			case "report envelope":
				rows = nil
			case "report duplicate":
				rows = append(rows, raw)
			case "report bad pin":
				pin.SHA256 = hash(nil)
			case "report late drift", "report reused buffers":
				fetch := w.Fetch
				w.Fetch = func(c context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
					h, sig, err := fetch(c, n, i, challenge)
					if name == "report reused buffers" {
						clear(body)
						clear(rows)
					} else if calls == 2 {
						clear(sig)
					}
					return h, sig, err
				}
			}
			err := w.compareCurrentReport(ctx, s, scan, pin, rows, n, body)
			if name == "report valid" || name == "report reused buffers" {
				if err != nil || calls != 2 || scans != 1 {
					t.Fatal(err, calls, scans)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("report accepted", err)
			}
			return
		}
		got, err := w.verify(ctx, s, scan, pin, rows)
		if name == "valid" || name == "empty" {
			want := head
			if name == "empty" {
				want = prior
			}
			if err != nil || got != want || calls != 2 || scans != 1 {
				t.Fatalf("got %+v %v, %d reads and %d scans", got, err, calls, scans)
			}
			return
		}
		if got != (upgradeIssuerHead{}) || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("got %+v %v", got, err)
		}
		wantReads, wantScans := 1, 0
		switch name {
		case "active key", "retired key", "inventory witness", "publisher":
			wantReads = 0
		case "replay", "changed head", "changed count", "late second", "canceled":
			wantReads, wantScans = 2, 1
		case "rewritten history", "failed scan", "omitted consumed grant", "untrusted prior":
			wantScans = 1
		}
		if calls != wantReads || scans != wantScans {
			t.Fatalf("%d reads and %d scans, expected %d and %d", calls, scans, wantReads, wantScans)
		}
	}
	for _, name := range []string{"report ignored first", "report ignored last", "report valid", "report reporter", "report plan", "report receipt", "report envelope", "report duplicate", "report bad pin", "report late drift", "report reused buffers", "valid", "empty", "active key", "retired key", "publisher", "inventory witness", "wrong signer", "unavailable", "wrong install", "wrong node", "wrong trust", "replace pin", "replay", "changed head", "changed count", "canceled", "untrusted prior", "failed scan", "omitted consumed grant", "rewritten history"} {
		t.Run(name, func(t *testing.T) { check(t, name) })
	}
	for _, name := range []string{"late first", "late second", "review cap"} {
		t.Run(name, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { check(t, name) }) })
	}
}
