package serviceinstall

import (
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/release"
)

func TestUpgradeSourcePolicy(t *testing.T) {
	for _, name := range []string{"completed", "rolled_back", "lower_floor", "policy", "controllers", "reboot", "host_pin", "missing_target", "agent"} {
		t.Run(name, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			old := newUpgradeFixture(t)
			old.e.Manifest.Version = f.initial.Version
			old.e.Manifest.Files = slices.DeleteFunc(old.e.Manifest.Files, func(e release.Entry) bool { return e.Path == release.CompatPath })
			old.b.TargetAgentSHA256 = f.e.Installed.Agent.SHA256
			agent := "old"
			if name == "agent" {
				agent = "bad"
				old.b.TargetAgentSHA256 = hash([]byte(agent))
			}
			_, signed := archiveUpgrade(t, old, agent)
			delete(catalog, f.initial.ManifestSHA256)
			f.initial.ManifestSHA256 = old.b.ManifestSHA256
			catalog[f.initial.ManifestSHA256] = signed[f.initial.ManifestSHA256]
			p := f.e.Installed
			h := &f.e.Host
			h.Artifacts = slices.Clone(h.Artifacts)
			h.CPUVirtualization, h.KVMAccessible, h.ClockSynchronized, h.Systemd = true, true, true, true
			h.CgroupControllers = []string{"memory", "pids", "cpu"}
			h.OSID, h.OSVersion, h.Kernel, h.Filesystem = "ubuntu", "24.04", f.e.Generation.Kernel, "xfs"
			h.MemoryAvailableBytes, h.DiskAvailableBytes = p.Config.Installer.MinMemoryBytes, p.Config.Installer.MinDiskBytes
			raw, err := DeriveTeardownFile(p, configRoot+"/preflight.json", []byte(f.initial.HelperPreflight))
			if err != nil {
				t.Fatal(err)
			}
			var cfg installer.Config
			if decode(raw, &cfg) != nil {
				t.Fatal("preflight")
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
			idx := 1
			switch name {
			case "rolled_back":
				idx = 0
			case "lower_floor":
				f.e.DataFloor = "v1.2.0"
			case "policy":
				f.e.Generation.PreflightPolicySHA256 = hash(nil)
			case "controllers":
				h.CgroupControllers = h.CgroupControllers[:2]
			case "reboot":
				h.RebootRequired = true
			case "host_pin":
				h.Artifacts[0].SHA256 = hash(nil)
			case "missing_target":
				f.e.Compat = nil
			}
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[idx])
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(p)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
			source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
			source.Initial, source.Releases = f.initial, catalog
			history, err := source.verifySnapshotHistory(t.Context(), reply, func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, e := verify(records)
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, e
			})
			if name == "completed" || name == "rolled_back" {
				if err != nil || len(history.used) != 1 || history.pins.sourceWithoutCompat != (idx == 0) || history.pins.sourceHelperStartWritesState ||
					history.pins.dataFloor != f.initial.Version || history.pins.securityFloor < *f.e.SecurityFloor {
					t.Fatal("source history", err, history.pins.dataFloor)
				}
			} else if err != ErrRecoveryRequired || history.used != nil {
				t.Fatal("accepted inconsistent source", err)
			}
			if p.Snapshot.Artifacts[0].Path != p.Agent.Path || h.Artifacts[0].Path != p.Agent.Path {
				t.Fatal("modified original evidence")
			}
		})
	}
}
