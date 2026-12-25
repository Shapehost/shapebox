package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestUpgradeReportComparison(t *testing.T) {
	f := newUpgradeFixture(t)
	node := f.a.NodeID
	inv := upgradeInventory{NodeID: node, History: map[string]upgradeHistoricalProof{f.b.FromReceiptSHA256: {f.e, f.now}}}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	auth := f.sign(t)
	head := hash([]byte(records["receipt.json"]))
	plan := hash([]byte(records["plan.json"]))
	pending := `{"plan_sha256":"` + plan + `","authorization_sha256":"` + hash(auth) + `"}`
	part := strings.TrimSuffix(pending, "}") + `,"receipt_sha256":"` + head + `"`
	raw := part + `,"outcome":"completed"}`
	boundary := raw + strings.Repeat(" ", (16<<10)-len(raw))
	if _, err := parseUpgradeReport([]byte(boundary)); err != nil {
		t.Fatal(err)
	}
	if _, err := parseUpgradeReport([]byte(boundary + " ")); err == nil {
		t.Fatal("oversized capability")
	}
	if err := inv.compareUpgradeReport([]byte(raw), node, head, auth, records); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pending, strings.Replace(raw, "completed", "rolled_back", 1), strings.Replace(raw, "completed", "node_unverified", 1), strings.Replace(raw, "completed", "rollback_failed", 1)} {
		if _, err := parseUpgradeReport([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if inv.compareUpgradeReport([]byte(s), node, head, auth, records) == nil {
			t.Fatal("non-completion")
		}
	}
	for name, bad := range map[string]string{
		"empty": "", "array": "[]", "null": "null", "trailing": raw + "{}", "torn": raw[:len(raw)-1],
		"missing outcome": part + "}", "missing receipt": strings.TrimSuffix(pending, "}") + `,"outcome":"completed"}`,
		"unknown": `{"extra":"x",` + raw[1:], "alias": strings.Replace(raw, "plan_sha256", "Plan_sha256", 1),
		"duplicate":  `{"pl\u0061n_sha256":"` + plan + `",` + raw[1:],
		"null value": part + `,"outcome":null}`, "numeric": part + `,"outcome":1}`,
		"bad outcome": strings.Replace(raw, "completed", "ready", 1), "oversize": raw + strings.Repeat(" ", 16<<10),
		"bad authorization": strings.Replace(raw, hash(auth), "bad", 1), "upper plan": strings.Replace(raw, plan, strings.ToUpper(plan), 1),
		"short receipt": strings.Replace(raw, head, head[:63], 1),
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := parseUpgradeReport([]byte(bad)); !errors.Is(err, ErrRecoveryRequired) || r != (upgradeReport{}) {
				t.Fatal("accepted malformed report")
			}
		})
	}
	for _, digest := range []string{plan, head, hash(auth)} {
		if inv.compareUpgradeReport([]byte(strings.Replace(raw, digest, hash(nil), 1)), node, head, auth, records) == nil {
			t.Fatal("accepted substituted digest")
		}
	}
	bad := maps.Clone(records)
	delete(bad, "helper_started.json")
	if inv.compareUpgradeReport([]byte(raw), f.a.ID, head, auth, records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, hash(nil), auth, records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, head, append(auth, ' '), records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, head, auth, bad) == nil {
		t.Fatal("accepted unrelated evidence")
	}
}

func (inv upgradeInventory) compareUpgradeReport(raw []byte, reporter, head string, envelope []byte, records map[string]string) error {
	r, err := parseUpgradeReport(raw)
	if err != nil || reporter != inv.NodeID || !upgradeID.MatchString(reporter) {
		return ErrRecoveryRequired
	}
	a, err := inv.verifyRecords(records)
	if err != nil {
		return ErrRecoveryRequired
	}
	return r.compare(a, head, envelope, records)
}

func TestUpgradeReportIssuerEvidence(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	receipt := records["receipt.json"]
	envelope := f.sign(t)
	report := upgradeReport{hash(envelope), hash([]byte(records["plan.json"])), hash([]byte(receipt)), "completed"}
	inventory, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, report.Receipt}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
	s := fixtureUpgradeSource(inventory, key, node, &reply)
	s.Initial, s.Releases = f.initial, catalog
	prior := initialUpgradeIssuerHead(node, install)
	// Unused issuances on both sides make the matching grant distinct
	// from both the journal position (1) and the current issuer head (3).
	head := prior
	var history []string
	total := 0
	for _, id := range []string{strings.Repeat("d", 32), f.a.ID, strings.Repeat("e", 32)} {
		grant := *f
		grant.a.ID = id
		row := upgradeIssuerEntry{head.Count + 1, head.SHA256, strings.Repeat("c", 32), hash([]byte(id)), grant.sign(t)}
		raw := string(upgradeJSON(t, row))
		history = append(history, raw)
		total += len(raw)
		head = upgradeIssuerHead{row.Sequence, hash([]byte(raw))}
	}
	want := upgradeReportIssuerEvidence{
		Head: head, Sequence: 2, CanonicalBytes: total, Envelope: string(envelope),
		Receipt: receipt, InstallSHA256: install, PublicKey: base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), Report: report,
	}
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"verified", "changed head", "ignored failure", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rows := append([]string(nil), history...)
			body := []byte(fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q,"receipt_sha256":%q,"outcome":"completed"}`, report.Authorization, report.Plan, report.Receipt))
			calls := 0
			w := upgradeIssuerWitness{Key: pub}
			w.Fetch = func(_ context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				clear(body)
				clear(rows)
				h := head
				if calls == 2 {
					switch name {
					case "changed head":
						h.SHA256 = hash(nil)
					case "canceled":
						cancel()
					}
				}
				statement := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), h.Count, h.SHA256}
				msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
				return h, ed25519.Sign(signer, append(msg, upgradeJSON(t, statement)...)), nil
			}
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				batch := maps.Clone(records)
				a, err := verify(batch)
				if err != nil {
					t.Fatal(err)
				}
				clear(batch)
				if name == "ignored failure" {
					_, _ = verify(nil)
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			}
			got, err := w.reviewCurrentReportIssuer(ctx, s, scan, prior, rows, node, body)
			if name == "verified" {
				if err != nil || got != want || calls != 2 {
					t.Fatalf("unexpected evidence or witness count: calls=%d err=%v", calls, err)
				}
			} else if err != ErrRecoveryRequired || got != (upgradeReportIssuerEvidence{}) {
				t.Fatal("returned evidence after failed review", err)
			}
		})
	}
}
