package serviceinstall

import (
	"crypto/ed25519"
	"maps"
	"strings"
	"testing"
	"time"
)

// Retain the failed agent and the original signed source. The next grant
// must name a different agent and the generation observed after rollback.
func rollbackSuccessorFixture(t *testing.T, root string, device, inode uint64) (upgradeCurrentSource, upgradeCurrentReply, map[string]string, map[string]string) {
	t.Helper()
	f := newUpgradeFixture(t)
	p := &f.e.Installed
	p.Config.ResourceEnvelope = false
	p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
	p.Snapshot.DataDevice, p.Snapshot.DataInode = device, inode
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, *p, f.e.NodeID))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	*p = sealFixture(*p)
	f.b.FromPlanSHA256 = p.Digest
	f.e.Host = p.Snapshot
	f.e.Host.ObservedAt = f.now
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
	s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: catalog, Witness: witness, rollbackSource: legacyNodeSource{f.initial.ManifestSHA256, p.Agent.SHA256}}
	snapshot := upgradeSnapshot{1, f.e.NodeID, hash(installIntentBytes(*p)), f.b.FromReceiptSHA256, ""}
	target, ok := upgradedPlan(*p, f.e.Manifest)
	if !ok {
		t.Fatal("missing first target")
	}
	from, _, ok := upgradedPreflights(*p, target, f.initial)
	if !ok {
		t.Fatal("missing initial preflight")
	}
	first, rollback := fullRollbackRecords(t, f, 8, target, from)
	first["receipt.json"] = string(upgradeJSON(t, rollback))
	proof := string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))

	f.e.DataFloor = f.e.Compat.Record.NodeRollbackFloor
	f.e.Consumed[f.b.AuthorizationSHA256] = f.a.ID
	f.b.FromReceiptSHA256 = hash([]byte(first["receipt.json"]))
	f.e.HeadReceiptSHA256 = f.b.FromReceiptSHA256
	f.now = rollback.VerifiedAt.Add(time.Second)
	f.e.Host.ObservedAt, f.a.IssuedAt = f.now, f.now
	f.e.Generation.CgroupInode = rollback.RestoredCgroupInode
	f.b.GenerationSHA256, f.a.GenerationSHA256 = rollback.Evidence.ToGenerationSHA256, rollback.Evidence.ToGenerationSHA256
	f.a.ID = strings.Repeat("d", 32)
	const agent = "replacement"
	f.b.TargetAgentSHA256, f.b.TargetAgentSize = hash([]byte(agent)), int64(len(agent))
	f.a.Artifacts.Helper = f.b.TargetAgentSHA256
	_, replacement := archiveUpgradeWithKey(t, f, agent, publisher)
	maps.Copy(catalog, replacement)
	f.check(t, f.sign(t), nil)
	target, ok = upgradedPlan(*p, f.e.Manifest)
	if !ok {
		t.Fatal("missing second target")
	}
	_, to, ok := upgradedPreflights(*p, target, f.initial)
	if !ok {
		t.Fatal("missing target preflight")
	}
	next := f.e.Generation
	next.CgroupInode++
	next.HelperSHA256 = f.b.TargetAgentSHA256
	next.Artifacts = &f.a.Artifacts
	second := upgradeFullRecords(t, f, f.initial.ManifestSHA256, hash(to), next.SHA256())
	snapshot.HeadSHA256 = hash([]byte(second["receipt.json"]))
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{proof, string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
	return s, reply, first, second
}

func TestRollbackSuccessor(t *testing.T) {
	s, reply, first, second := rollbackSuccessorFixture(t, "/var/lib/test-service-data", 1, 12)
	scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		used := upgradeConsumption{}
		for _, records := range []map[string]string{first, second} {
			attempt, err := verify(records)
			if err != nil {
				return nil, err
			}
			used[attempt.Intent.AuthorizationSHA256] = attempt.AuthorizationID
		}
		return used, nil
	}
	h, err := s.verifySnapshotHistory(t.Context(), reply, scan)
	if err != nil || len(h.used) != 2 || h.pins.restoredGeneration != "" || h.pins.sourceWithoutCompat || len(h.pins.retainedAgents) != 3 || h.pins.artifacts.Helper != hash([]byte("replacement")) || h.snapshot.HeadSHA256 != hash([]byte(second["receipt.json"])) {
		t.Fatal("missing authenticated successor", err)
	}
}
