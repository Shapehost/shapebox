package serviceinstall

import (
	"crypto/ed25519"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Sign each mutated history independently so the snapshot signature cannot
// mask a missing receipt, file, generation or predecessor check.
func TestRollbackSnapshotHistory(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	_, publisher, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
	initialUpgradeFixtureWithKey(t, f, catalog, publisher)
	legacyInitialRelease(t, f, catalog, publisher)
	witness, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := f.e.Installed
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("invalid target")
	}
	from, to, ok := upgradedPreflights(p, target, f.initial)
	if !ok || hash(from) == hash(to) {
		t.Fatal("missing preflight change")
	}
	restored := f.e.Generation
	restored.CgroupInode++
	for _, fault := range []string{
		"swap", "candidate", "unapproved", "wrong_manifest", "wrong_agent", "head", "wrong_link", "broken_stage",
		"source", "target", "preflight", "unit", "staged_agent", "from_generation", "generation", "inode",
		"intent_time", "future", "noncanonical", "missing_proof", "missing_target",
	} {
		t.Run(fault, func(t *testing.T) {
			n := 8
			if fault == "swap" {
				n = 6
			}
			stages := append(upgradegrant.CompletedStages()[:n], "rollback_intent")
			records := upgradeRecords(t, f, upgradeReplayAttempt{Stages: stages, Outcome: "rolled_back"})
			var compact upgradeJournalReceipt
			if !canonicalUpgradeRecord(records["receipt.json"], &compact) {
				t.Fatal("missing rollback chain")
			}
			e := upgradegrant.Completion{
				Version: 1, Class: "ii", Ready: "not_claimed",
				FromManifestSHA256: f.initial.ManifestSHA256, ToManifestSHA256: f.b.ManifestSHA256,
				FromGenerationSHA256: f.b.GenerationSHA256, ToGenerationSHA256: restored.SHA256(),
			}
			for i := range stages {
				e.StageTimes = append(e.StageTimes, f.now.Add(time.Duration(i)*time.Second))
			}
			add := func(path, digest string, mode uint32) {
				e.Files = append(e.Files, upgradegrant.ReceiptFile{Path: path, SHA256: digest, Mode: mode, Device: 1, Inode: uint64(100 + len(e.Files))})
			}
			add(configRoot+"/preflight.json", hash(from), 0600)
			units := installationUnits(p)
			slices.Sort(units)
			for _, unit := range units {
				path := unitPath(unit)
				raw, ok := InstalledFileBytes(p, path)
				if !ok {
					t.Fatal("missing original unit", path)
				}
				add(path, hash(raw), 0644)
			}
			add(installedAgentPath(target), target.Agent.SHA256, 0555)
			r := upgradegrant.RollbackReceipt{
				UnverifiedReceipt: upgradegrant.UnverifiedReceipt{
					Binding: compact.Binding, Stages: stages, LastStageSHA256: compact.LastStageSHA256,
					Outcome: "rolled_back", Evidence: e,
				},
				RestoredCgroupInode: restored.CgroupInode, VerifiedAt: f.now.Add(time.Minute),
			}
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: maps.Clone(catalog), Witness: witness}
			s.rollbackSource = legacyNodeSource{f.initial.ManifestSHA256, p.Agent.SHA256}
			other := hash([]byte("different"))
			switch fault {
			case "unapproved":
				s.rollbackSource = legacyNodeSource{}
			case "wrong_manifest":
				s.rollbackSource.manifest = other
			case "wrong_agent":
				s.rollbackSource.agent = target.Agent.SHA256
			case "wrong_link":
				r.LastStageSHA256 = other
			case "broken_stage":
				records["swapped.json"] = records["staged.json"]
			case "source":
				r.Evidence.FromManifestSHA256 = other
			case "target":
				r.Evidence.ToManifestSHA256 = other
			case "preflight":
				r.Evidence.Files[0].SHA256 = hash(to)
			case "unit":
				r.Evidence.Files[1].SHA256 = other
			case "staged_agent":
				agent := &r.Evidence.Files[len(e.Files)-1]
				agent.Path, agent.SHA256 = installedAgentPath(p), p.Agent.SHA256
			case "from_generation":
				r.Evidence.FromGenerationSHA256 = other
			case "generation":
				r.Evidence.ToGenerationSHA256 = other
			case "inode":
				r.RestoredCgroupInode++
			case "intent_time":
				r.Evidence.StageTimes[0] = f.now.Add(time.Millisecond)
			case "future":
				r.VerifiedAt = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
			case "missing_target":
				delete(s.Releases, f.b.ManifestSHA256)
			}
			if !r.Valid() {
				t.Fatal("expected a well-formed receipt")
			}
			records["receipt.json"] = string(upgradeJSON(t, r))
			if fault == "noncanonical" {
				records["receipt.json"] += "\n"
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(p)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			if fault == "head" {
				snapshot.HeadSHA256 = other
			}
			proof := upgradeHistoricalProof{f.e, f.now}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, proof))}}
			if fault == "missing_proof" {
				reply.Proofs = nil
			}
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				if err != nil {
					return nil, err
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			}
			h, err := s.verifySnapshotHistory(t.Context(), reply, scan)
			if fault != "swap" && fault != "candidate" {
				if err != ErrRecoveryRequired || !reflect.DeepEqual(h, verifiedUpgradeHistory{}) {
					t.Fatal("invalid history returned a projection", err)
				}
				return
			}
			if err != nil || h.snapshot != snapshot || len(h.used) != 1 || h.used[f.b.AuthorizationSHA256] != f.a.ID {
				t.Fatal("missing witnessed consumption", err)
			}
			responder := fixtureCurrentResponder(s, key, &reply, scan)
			s.Fetch = responder.reply
			used, err := s.verifyScan(t.Context(), scan)
			if err != nil || !maps.Equal(used, h.used) {
				t.Fatal("fresh challenge lost rollback consumption", err)
			}
			reader := s
			reader.rollbackSource = legacyNodeSource{}
			if got, err := reader.verifyScan(t.Context(), scan); err != ErrRecoveryRequired || got != nil {
				t.Fatal("reader relied on responder approval", err)
			}
			responder.catalog.rollbackSource = legacyNodeSource{}
			requireCurrentRefusal(t, t.Context(), responder, s.NodeID, [32]byte{1})
			// Isolate the downgrade rule with an otherwise eligible compact attempt.
			prior, err := s.initialPins(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			attempt := upgradeReplayAttempt{Outcome: "rolled_back", Stages: stages}
			control := prior
			if !control.advanceHistory(proof, attempt, f.initial, f.b.ManifestSHA256, s.rollbackSource, nil, records["plan.json"]) {
				t.Fatal("compact baseline rejected")
			}
			prior.restoredGeneration = proof.Generation.SHA256()
			before := prior
			if prior.advanceHistory(proof, attempt, f.initial, f.b.ManifestSHA256, s.rollbackSource, nil, records["plan.json"]) || !reflect.DeepEqual(before, prior) {
				t.Fatal("compact rollback weakened restored generation requirement")
			}
			pins := h.pins
			if pins.plan != p.Digest || pins.manifestSHA256 != f.initial.ManifestSHA256 || pins.release != f.initial.Version ||
				!pins.sourceWithoutCompat || pins.installedPreflightSHA256 != hash(from) ||
				!slices.Equal(pins.retainedAgents, []string{p.Agent.SHA256, target.Agent.SHA256}) {
				t.Fatal("rollback lost original installation or staged release")
			}
			next := f.e
			next.Generation = restored
			next.Host.ObservedAt = r.VerifiedAt
			next.HeadReceiptSHA256, next.Consumed = snapshot.HeadSHA256, h.used
			if !pins.matches(next) {
				t.Fatal("restored observation rejected at verification time")
			}
			if _, _, ok := pins.target(next, f.initial); ok {
				t.Fatal("reused staged release")
			}
			next.Host.ObservedAt = r.VerifiedAt.Add(-time.Nanosecond)
			if pins.matches(next) {
				t.Fatal("accepted observation preceding health verification")
			}
			next.Host.ObservedAt = r.VerifiedAt.Add(time.Second)
			next.Generation = f.e.Generation
			if pins.matches(next) {
				t.Fatal("accepted pre-rollback generation")
			}
		})
	}
}
