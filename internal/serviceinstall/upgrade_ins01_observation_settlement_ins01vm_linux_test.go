//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01SettlementDir(t *testing.T) *os.File {
	t.Helper()
	name := t.TempDir()
	journalOK(t, os.Chmod(name, 0700))
	dir, err := os.Open(name)
	journalOK(t, err)
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func TestINS01ObservationSettlementReservation(t *testing.T) {
	f := newINS01WitnessFixture(t)
	for _, fault := range []string{"alias", "occupied", "pins", "unsafe", "replaced", "abandoned"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			a, _ := f.start(t, ctx, f.read)
			store, pins := ins01SettlementDir(t), ins01SettlementDir(t)
			switch fault {
			case "alias":
				pins = store
			case "occupied":
				journalOK(t, os.WriteFile(filepath.Join(store.Name(), "other"), []byte("occupied"), 0600))
			case "pins":
				journalOK(t, os.WriteFile(filepath.Join(pins.Name(), "other"), []byte("occupied"), 0600))
			case "unsafe":
				journalOK(t, os.Chmod(store.Name(), 0755))
			}
			s, err := a.retainInventory(ctx, store, pins)
			if fault != "replaced" && fault != "abandoned" {
				if err == nil || s != nil {
					t.Fatal("reserved unsafe inventory")
				}
				return
			}
			if err != nil || !s.original(ctx) {
				t.Fatal("missing initial inventory")
			}
			if _, err := a.retainInventory(ctx, store, pins); err == nil {
				t.Fatal("reserved a second genesis")
			}
			if fault == "replaced" {
				name := filepath.Join(store.Name(), s.anchor+".snapshot")
				raw, err := os.ReadFile(name)
				journalOK(t, err)
				journalOK(t, os.WriteFile(name+".replacement", raw, 0600))
				journalOK(t, os.Rename(name+".replacement", name))
				if s.original(ctx) {
					t.Fatal("accepted replacement genesis")
				}
			}
			if got, err := s.settleRollback(ctx, ins01SettlementInput{}); err == nil || got != "" || a.inventoryKey != nil || a.issuerKey != nil {
				t.Fatal("failed settlement retained authority")
			}
			if _, err := s.settleRollback(ctx, ins01SettlementInput{}); err == nil {
				t.Fatal("retried settlement")
			}
		})
	}
}

// Exercise the real signed history, challenge verifier and durable pin
// format without starting services. The synthetic review below supplies
// the post-audit comparison tested separately against PostgreSQL.
func ins01SettlementFixture(t *testing.T, n int) (*ins01Settlement, ins01SettlementInput, rollbackSnapshotSigner, rollbackSnapshotProposal) {
	t.Helper()
	f := newUpgradeFixture(t)
	defer clear(f.key)
	f.now = time.Now().UTC().Truncate(time.Second).Add(-90 * time.Second)
	f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(600*time.Second)
	f.e.CertificateExpires = f.now.Add(time.Hour)
	ca := []byte("test node CA")
	f.e.Installed.NodeCA.SHA256 = hash(ca)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.e.Host = f.e.Installed.Snapshot
	f.e.Host.ObservedAt = f.now
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	_, publisher, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(publisher)
	_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
	initialUpgradeFixtureWithDeclaration(t, f, catalog, publisher, upgradeNodeSource(t, f.e.Installed, f.e.NodeID), ins01SourceWritesState)
	prior := initialUpgradeIssuerHead(f.a.NodeID, f.b.FromReceiptSHA256)
	actor, request, auth := strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prior.SHA256, actor, request, json.RawMessage(auth)}))
	fixture := ins01WitnessFixture{installedObservationInput{
		catalog: upgradeCurrentSource{NodeID: f.a.NodeID, Initial: f.initial, Releases: catalog,
			modernSources: map[string]string{f.initial.ManifestSHA256: f.e.Installed.Agent.SHA256}},
		enrolled: [32]byte{1}, ca: ca, prior: prior, rows: []string{row}, protected: func(context.Context) error { return nil },
	}, actor, request, string(auth)}
	a, in := fixture.start(t, t.Context(), fixture.read)
	s, err := a.retainInventory(t.Context(), ins01SettlementDir(t), ins01SettlementDir(t))
	journalOK(t, err)
	_, tail := interruptedUpgradeFixture(t, f, n)
	addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
	receipt := rollbackExitReceipt(t, f, tail, n, "rolled_back")
	tail.Records["receipt.json"] = receipt
	historical := string(upgradeJSON(t, tail.Proof))
	e := modernRollbackObservationFixture(t, historical, receipt, a.report.HeadSHA256)
	want := ins01SettlementInput{Reviewed: tail.Reviewed, Generation: e.generation, ReceiptSHA256: hash([]byte(receipt))}
	if !e.validObservation(f.a.NodeID, f.b.FromReceiptSHA256) || want.matches(a, e) != (n == 8) {
		t.Fatal("wrong rollback stage classification")
	}
	snap := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, want.ReceiptSHA256}
	journal := &upgradeJournalSnapshot{attempts: []string{tail.Directory}, install: map[string]string{
		"intent.json": string(installIntentBytes(f.e.Installed)), "complete.json": f.initial.Completion}}
	review := ins01SettlementReview{ins01Settlement: s, journal: journal}
	genesis := upgradeCurrentReply{Envelope: a.envelope, Proofs: []string{}}
	responder := fixtureCurrentResponder(in.catalog, a.inventoryKey, &genesis, review.prefix)
	responder.observe = s.predecessor
	responder.issuer = in.witness.Key
	signer := rollbackSnapshotSigner{prior: responder, issuerPrefix: prior, rows: in.rows, fetchIssuer: in.witness.Fetch,
		operator: func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) { return e.confirmation, nil },
		observe:  func(context.Context) (rollbackWitnessEvidence, error) { return e, nil },
		audited:  e.confirmation,
		scan: func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			attempt, err := verify(tail.Records)
			if err != nil {
				return nil, err
			}
			return upgradeConsumption{attempt.Intent.AuthorizationSHA256: attempt.AuthorizationID}, nil
		}}
	return s, want, signer, rollbackSnapshotProposal{previous: s.anchor, snapshot: snap, proofs: []string{historical}}
}

func TestINS01ObservationSettlementEvidence(t *testing.T) {
	ins01SettlementFixture(t, 6) // Valid swap rollback, ineligible for this run.
	s, in, signer, _ := ins01SettlementFixture(t, 8)
	e, err := signer.observe(t.Context())
	journalOK(t, err)
	for _, fault := range []string{"generation", "receipt", "review", "enrollment", "issuer", "raw"} {
		v, changed := in, e
		switch fault {
		case "generation":
			v.Generation = hash(nil)
		case "receipt":
			v.ReceiptSHA256 = hash(nil)
		case "review":
			v.Reviewed = hash(nil)
		case "enrollment":
			changed.confirmation.Registration.Certificate[0]++
		case "issuer":
			changed.confirmation.Registration.IssuerHeadSHA256 = hash(nil)
		case "raw":
			changed.receipt += " "
			v.ReceiptSHA256 = hash([]byte(changed.receipt))
		}
		if v.matches(s.authority, changed) {
			t.Fatal("accepted drift", fault)
		}
	}
}

func TestINS01ObservationSettlementPromotion(t *testing.T) {
	for _, fault := range []string{"stable", "audit", "predecessor", "guard", "uncertain", "late"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			s, _, signer, proposal := ins01SettlementFixture(t, 8)
			signed, err := signer.signRollback(ctx, proposal)
			journalOK(t, err)
			switch fault {
			case "audit":
				signer.audited = upgradegrant.RollbackHeartbeatConfirmation{}
			case "predecessor":
				journalOK(t, s.pins.advance(ctx, s.anchor, hash(nil)))
			case "uncertain":
				s.pins.syncFile = func(*os.File) error { return ErrRecoveryRequired }
			}
			calls := 0
			next, err := s.promote(ctx, signer, signed, func(context.Context) bool { return true }, func(context.Context) bool {
				calls++
				return fault != "guard" && !(fault == "late" && calls == 2)
			})
			if fault == "stable" {
				if err != nil || next != signed.digest() || calls != 2 {
					t.Fatal("promotion failed")
				}
			} else if err == nil || next != "" {
				t.Fatal("released uncertain inventory")
			}
			s.pins.syncFile = (*os.File).Sync
			head, err := s.pins.current(ctx)
			journalOK(t, err)
			want := s.anchor
			switch fault {
			case "stable", "uncertain", "late":
				want = signed.digest()
			case "predecessor":
				want = hash(nil)
			}
			if head != want {
				t.Fatal("incorrect durable head or compensated write")
			}
			if _, err := s.predecessor(ctx); err != nil {
				t.Fatal("predecessor lost")
			}
			if fault != "predecessor" {
				got, err := s.archive.load(ctx, signed.digest())
				if err != nil || got.digest() != signed.digest() {
					t.Fatal("staged snapshot missing")
				}
			}
		})
	}
}
