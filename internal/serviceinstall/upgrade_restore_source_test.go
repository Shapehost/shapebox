package serviceinstall

import (
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/release"
)

func legacyRestoreSource(t *testing.T, f *upgradeFixture) upgradeHistoryPins {
	t.Helper()
	pins, _ := legacyRestoreCatalog(t, f)
	return pins
}

func legacyRestoreCatalog(t *testing.T, f *upgradeFixture) (upgradeHistoryPins, map[string]upgradeReleaseArchive) {
	t.Helper()
	_, catalog := archiveUpgrade(t, f, "new")
	initialUpgradeFixture(t, f, catalog)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	legacyInitialRelease(t, f, catalog, key)
	witness, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	source := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: catalog, Witness: witness}
	pins, err := source.initialPins(t.Context(), upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(f.e.Installed)),
		InstallReceiptSHA256: f.b.FromReceiptSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, ok := pins.target(f.e, f.initial); !ok || !pins.sourceWithoutCompat || !pins.matches(f.e) {
		t.Fatal("signed initial release did not establish the legacy source")
	}
	return pins, catalog
}

// Omit compat before signing the original release. Missing files in a
// previously signed archive must never select the legacy health check.
func legacyInitialRelease(t *testing.T, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, key ed25519.PrivateKey) {
	t.Helper()
	p := f.e.Installed
	old := newUpgradeFixture(t)
	old.e.Manifest.Version = f.initial.Version
	old.e.Manifest.Files = slices.DeleteFunc(old.e.Manifest.Files, func(entry release.Entry) bool {
		return entry.Path == release.CompatPath
	})
	old.b.TargetAgentSHA256 = p.Agent.SHA256
	_, signed := archiveUpgradeWithKey(t, old, "old", key)
	delete(catalog, f.initial.ManifestSHA256)
	f.initial.ManifestSHA256 = old.b.ManifestSHA256
	catalog[f.initial.ManifestSHA256] = signed[f.initial.ManifestSHA256]

	h := &f.e.Host
	h.CPUVirtualization, h.KVMAccessible, h.ClockSynchronized, h.Systemd = true, true, true, true
	h.CgroupControllers = []string{"memory", "pids", "cpu"}
	h.OSID, h.OSVersion, h.Kernel, h.Filesystem = "ubuntu", "24.04", f.e.Generation.Kernel, "xfs"
	h.MemoryAvailableBytes, h.DiskAvailableBytes = p.Config.Installer.MinMemoryBytes, p.Config.Installer.MinDiskBytes
	raw, err := DeriveTeardownFile(p, configRoot+"/preflight.json", []byte(f.initial.HelperPreflight))
	if err != nil {
		t.Fatal(err)
	}
	var cfg installer.Config
	if err := decode(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	observed := *h
	observed.Artifacts = slices.Clone(h.Artifacts)
	observed.Artifacts[0].Path = installer.SelfNodeAgentPath(p.Agent.SHA256)
	policy, err := installer.PreflightPolicyDigest(cfg, observed, p.Agent.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	f.e.Generation.PreflightPolicySHA256 = policy
	f.e.DataFloor = f.initial.Version
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
}

func TestLegacyNodeSource(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	pins := legacyRestoreSource(t, f)
	var auth upgradeAuthorization
	raw := f.sign(t)
	if !canonicalUpgradeRecord(string(raw), &auth) {
		t.Fatal("invalid fixture")
	}
	if err := validateUpgradePlanAuthority(f.b, raw, f.e, f.now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stable", "unknown", "modern", "wrong_agent", "wrong_manifest", "wrong_release", "changed_history", "changed_plan", "changed_preflight", "missing_target", "retained_target", "generation", "envelope", "floor", "authorization"} {
		t.Run(name, func(t *testing.T) {
			p, i := pins, f.initial
			proof := upgradeHistoricalProof{f.e, f.now}
			plan := upgradeJournalPlan{1, f.b, auth}
			source := legacyNodeSource{i.ManifestSHA256, proof.Installed.Agent.SHA256}
			switch name {
			case "unknown":
				source = legacyNodeSource{}
			case "modern":
				p.sourceWithoutCompat = false
			case "wrong_agent":
				source.agent = f.b.TargetAgentSHA256
			case "wrong_manifest":
				source.manifest = f.b.ManifestSHA256
			case "wrong_release":
				i.Version = "v9.9.9"
			case "changed_history":
				p.manifestSHA256 = hash(nil)
			case "changed_plan":
				p.plan = hash(nil)
			case "changed_preflight":
				i.HelperPreflight += " "
			case "missing_target":
				proof.Compat = nil
			case "retained_target":
				p.retainedAgents = append(slices.Clone(p.retainedAgents), f.b.TargetAgentSHA256)
			case "generation":
				proof.Generation.PreflightPolicySHA256 = hash(nil)
			case "envelope":
				proof.Installed.Config.ResourceEnvelope = true
			case "floor":
				p.dataFloor = "v9.9.9"
			case "authorization":
				plan.Authorization.Signature = ""
			}
			if source.matches(p, i, proof, plan) != (name == "stable") {
				t.Fatal("unexpected legacy source selection")
			}
		})
	}
}
