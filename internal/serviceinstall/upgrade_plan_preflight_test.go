package serviceinstall

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
)

// A helper configuration can contain different thresholds and artifacts
// from the installation configuration. Keep them through a second swap.
func TestUpgradePreflightProjection(t *testing.T) {
	f := newUpgradeFixture(t)
	p := f.e.Installed
	cfg := p.Config.Installer
	cfg.MinDiskBytes++
	cfg.Artifacts = []installer.Artifact{{Kind: "kernel", Path: "/opt/kernel", SHA256: hash([]byte("kernel"))}, p.Agent}
	setup := func(cfg installer.Config) (Plan, Plan, upgradeInitialInstall) {
		t.Helper()
		installed := p
		source := upgradeJSON(t, cfg)
		installed.HelperPreflight.SHA256 = hash(source)
		installed = SealPlan(installed)
		raw, err := json.MarshalIndent(installed, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		target, ok := upgradedPlan(installed, f.e.Manifest)
		if !ok {
			t.Fatal("target")
		}
		return installed, target, upgradeInitialInstall{Plan: string(raw) + "\n", HelperPreflight: string(source)}
	}
	installed, target, initial := setup(cfg)
	evidence := upgradeJSON(t, installed)
	from, to, ok := upgradedPreflights(installed, target, initial)
	if !ok || !bytes.Equal(evidence, upgradeJSON(t, installed)) || installed.HelperPreflight != target.HelperPreflight {
		t.Fatal("source evidence changed")
	}
	want, err := DeriveTeardownFile(installed, configRoot+"/preflight.json", []byte(initial.HelperPreflight))
	if err != nil || !bytes.Equal(want, from) {
		t.Fatal("old preflight differs from Apply")
	}
	expected := bytes.ReplaceAll(want, []byte(installed.Agent.SHA256), []byte(target.Agent.SHA256))
	if bytes.Equal(from, to) || !bytes.Equal(to, expected) {
		t.Fatal("only the helper path and hash may change")
	}
	back, restored, ok := upgradedPreflights(target, installed, initial)
	if !ok || !bytes.Equal(back, to) || !bytes.Equal(restored, from) {
		t.Fatal("rollback did not restore original bytes")
	}
	for _, name := range []string{"missing", "duplicate", "stale", "source bytes", "source path", "target pin", "missing plan"} {
		t.Run(name, func(t *testing.T) {
			c := cfg
			c.Artifacts = slices.Clone(c.Artifacts)
			switch name {
			case "missing":
				c.Artifacts = c.Artifacts[:1]
			case "duplicate":
				c.Artifacts = append(c.Artifacts, p.Agent)
			case "stale":
				c.Artifacts[1].SHA256 = target.Agent.SHA256
			}
			old, next, i := setup(c)
			switch name {
			case "source bytes":
				i.HelperPreflight += " "
			case "source path":
				old.HelperPreflight.Path += "-other"
			case "target pin":
				next.HelperPreflight.SHA256 = target.Agent.SHA256
			case "missing plan":
				i.Plan = ""
			}
			if a, b, ok := upgradedPreflights(old, next, i); ok || a != nil || b != nil {
				t.Fatal("accepted inconsistent preflight")
			}
		})
	}
}

func TestUpgradePreflightReceiptContinuity(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	p := f.e.Installed
	s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: catalog}
	pins, err := s.initialPins(t.Context(), upgradeSnapshot{InstallIntentSHA256: hash(installIntentBytes(p)), InstallReceiptSHA256: f.b.FromReceiptSHA256})
	if err != nil {
		t.Fatal(err)
	}
	proof := upgradeHistoricalProof{f.e, f.now}
	before := pins.installedPreflightSHA256
	if before == "" {
		t.Fatal("missing initial digest")
	}
	for _, a := range upgradeReplayFixture().Attempts {
		next := pins
		if !next.advance(proof, a, f.initial, f.b.ManifestSHA256) {
			t.Fatalf("refused %s", a.Outcome)
		}
		if a.Outcome == "rolled_back" {
			if next.manifestSHA256 != f.initial.ManifestSHA256 || next.installedPreflightSHA256 != before || next.plan != p.Digest {
				t.Fatal("rollback advanced installed pins")
			}
		} else {
			target, ok := upgradedPlan(p, f.e.Manifest)
			from, to, valid := upgradedPreflights(p, target, f.initial)
			if next.manifestSHA256 != f.b.ManifestSHA256 || !ok || !valid || hash(from) != before || hash(to) != next.installedPreflightSHA256 || next.plan != target.Digest {
				t.Fatal("completion pins do not match installed files")
			}
		}
		next = pins
		next.installedPreflightSHA256 = hash([]byte("wrong preflight"))
		if next.advance(proof, a, f.initial, f.b.ManifestSHA256) || next.plan != p.Digest {
			t.Fatal("accepted inconsistent from digest")
		}
	}
}
