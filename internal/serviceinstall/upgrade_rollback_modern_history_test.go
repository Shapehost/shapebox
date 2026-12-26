package serviceinstall

import (
	"crypto/ed25519"
	"maps"
	"reflect"
	"testing"
)

func TestModernRollbackHistory(t *testing.T) {
	f := newUpgradeFixture(t)
	_, publisher, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
	initialUpgradeFixtureWithKey(t, f, catalog, publisher)
	witness, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := f.e.Installed
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("invalid target")
	}
	from, _, ok := upgradedPreflights(p, target, f.initial)
	if !ok {
		t.Fatal("invalid source preflight")
	}
	manifest, agent := f.initial.ManifestSHA256, p.Agent.SHA256
	for _, fault := range []string{
		"swap", "helper", "cloned", "missing", "legacy", "ambiguous", "wrong_manifest",
		"wrong_agent", "malformed", "expired", "inode", "issuer", "reader", "responder",
	} {
		t.Run(fault, func(t *testing.T) {
			n := 8
			if fault == "swap" {
				n = 6
			}
			copy := *f
			if fault == "issuer" {
				copy.domain = "wrong domain"
			}
			records, r := fullRollbackRecords(t, &copy, n, target, from)
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: catalog, Witness: witness,
				modernSources: map[string]string{manifest: agent}}
			switch fault {
			case "cloned":
				pins := s.modernSources
				s = s.clonePins()
				delete(pins, manifest)
			case "missing":
				s.modernSources = nil
			case "legacy":
				s.modernSources = nil
				s.rollbackSource = legacyNodeSource{manifest, agent}
			case "ambiguous":
				s.rollbackSource = legacyNodeSource{manifest, agent}
			case "wrong_manifest":
				s.modernSources = map[string]string{f.b.ManifestSHA256: agent}
			case "wrong_agent":
				s.modernSources[manifest] = target.Agent.SHA256
			case "malformed":
				s.modernSources[""] = agent
			case "expired":
				r.VerifiedAt = f.e.CertificateExpires
			case "inode":
				r.RestoredCgroupInode = f.e.Generation.CgroupInode
			}
			if !r.Valid() {
				t.Fatal("invalid receipt fixture")
			}
			records["receipt.json"] = string(upgradeJSON(t, r))
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(p)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			proof := upgradeHistoricalProof{f.e, f.now}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, proof))}}
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				if err != nil {
					return nil, err
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			}
			h, err := s.verifySnapshotHistory(t.Context(), reply, scan)
			switch fault {
			case "swap", "helper", "cloned", "reader", "responder":
				if err != nil || h.snapshot != snapshot || h.pins.manifestSHA256 != manifest || h.pins.sourceWithoutCompat ||
					h.pins.restoredGeneration != r.Evidence.ToGenerationSHA256 || !h.pins.lastObservationFloor.Equal(r.VerifiedAt) ||
					len(h.used) != 1 || h.used[copy.b.AuthorizationSHA256] != f.a.ID {
					t.Fatal("lost modern rollback history", err)
				}
			default:
				if err != ErrRecoveryRequired || !reflect.DeepEqual(h, verifiedUpgradeHistory{}) {
					t.Fatal("accepted invalid rollback", err)
				}
				return
			}
			if fault == "helper" {
				testModernRollbackSigner(t, s, key, snapshot, reply, scan, copy.sign(t), records["receipt.json"])
			}
			responder := fixtureCurrentResponder(s, key, &reply, scan)
			if fault == "reader" {
				s.modernSources = nil
			}
			if fault == "responder" {
				responder.catalog.modernSources = nil
			}
			s.Fetch = responder.reply
			used, err := s.verifyScan(t.Context(), scan)
			if fault == "reader" || fault == "responder" {
				if err != ErrRecoveryRequired || used != nil {
					t.Fatal("missing independent source pins")
				}
			} else if err != nil || !maps.Equal(used, h.used) {
				t.Fatal("failed current challenge", err)
			}
		})
	}
}
