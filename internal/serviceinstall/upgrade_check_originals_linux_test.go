package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeOriginals(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned service files")
	}
	for _, name := range []string{"stable", "fresh_scan", "canceled", "changed_unit", "changed_preflight", "missing_unit", "linked_unit", "directory_mode", "directory_replaced", "wrong_initial"} {
		t.Run(name, func(t *testing.T) {
			f, _ := archivedUpgradeFixture(t)
			proof := upgradeHistoricalProof{f.e, f.now}
			p := proof.Installed
			const path = configRoot + "/preflight.json"
			raw, err := DeriveTeardownFile(p, path, []byte(f.initial.HelperPreflight))
			journalOK(t, err)
			originals := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				path:                     {body: string(raw), mode: 0600},
			}
			if p.Forwarding != nil {
				originals[unitPath(networkUnitName)] = upgradeBackupFile{body: p.Forwarding.Unit, mode: 0644}
			}
			files := pinnedUpgradeFormFixture(t, nil, originals)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			unit := filepath.Join(files.units.Name(), nodeUnitName)
			switch name {
			case "fresh_scan":
				var first, next upgradeFormScan
				_, err = scanUpgradeOriginals(ctx, files.units, files.config, proof, f.initial, &first)
				journalOK(t, err)
				journalOK(t, exclusive(unit+".new", []byte(p.NodeUnit), 0644))
				journalOK(t, os.Chown(unit+".new", 0, 0))
				journalOK(t, os.Rename(unit+".new", unit))
				_, err = scanUpgradeOriginals(ctx, files.units, files.config, proof, f.initial, &next)
				journalOK(t, err)
				key := unitPath(nodeUnitName)
				if first.files[1][key] != next.files[1][key] || first.stamps[1][key].Ino == next.stamps[1][key].Ino {
					t.Fatal("missed identical replacement between original scans")
				}
				invalid := proof
				invalid.Manifest.Files = nil
				if got, err := scanUpgradeOriginals(ctx, files.units, files.config, invalid, f.initial, &next); err != ErrRecoveryRequired || got != nil {
					t.Fatal("reused a previous target plan", err)
				}
				return
			case "canceled":
				cancel()
			case "changed_unit":
				journalOK(t, os.WriteFile(unit, []byte("changed"), 0644))
			case "changed_preflight":
				journalOK(t, os.WriteFile(filepath.Join(files.config.Name(), "preflight.json"), []byte("{}"), 0600))
			case "missing_unit":
				journalOK(t, os.Remove(unit))
			case "linked_unit":
				journalOK(t, os.Link(unit, unit+".link"))
			case "directory_mode":
				journalOK(t, files.units.Chmod(0775))
			case "directory_replaced":
				journalOK(t, os.Rename(files.config.Name(), files.config.Name()+".old"))
				journalOK(t, os.Mkdir(files.config.Name(), 0700))
			case "wrong_initial":
				f.initial.HelperPreflight += " "
			}
			err = checkUpgradeOriginals(ctx, files.units, files.config, proof, f.initial)
			if name == "stable" {
				journalOK(t, err)
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain original", err)
			}
		})
	}
}

func TestUpgradeConfigRecords(t *testing.T) {
	for _, name := range []string{"initial", "upgraded", "trust", "node_source", "helper", "node_ca", "ticket_hash", "invalid_receipt"} {
		t.Run(name, func(t *testing.T) {
			f, _ := archivedUpgradeFixture(t)
			p := f.e.Installed
			done, err := DecodeInstallCompletion(p, []byte(f.initial.Completion))
			journalOK(t, err)
			switch name {
			case "upgraded":
				next, ok := upgradedPlan(p, f.e.Manifest)
				if !ok {
					t.Fatal("invalid fixture")
				}
				p = next
			case "trust":
				f.initial.RuntimeTrust += " "
			case "node_source":
				f.initial.NodeConfig += " "
			case "invalid_receipt":
				f.initial.Completion = "{}"
			case "node_ca", "helper", "ticket_hash":
				path := configRoot + "/" + map[string]string{"node_ca": "node-ca.pem", "helper": "helper.json", "ticket_hash": "ticket"}[name]
				for i, r := range done.Files {
					if r.Path == path {
						done.Files[i].SHA256 = hash(nil)
					}
				}
				f.initial.Completion = string(upgradeJSON(t, done))
			}
			got, err := upgradeConfigRecords(p, f.initial)
			if name != "initial" && name != "upgraded" {
				if err != ErrRecoveryRequired {
					t.Fatal("accepted changed receipt", err)
				}
				return
			}
			journalOK(t, err)
			want := len(done.Files)
			if name == "upgraded" {
				want -= len(installationUnits(p)) + 1
			}
			if len(got.Files) != want {
				t.Fatal("incorrect retained inventory", len(got.Files), want)
			}
			for _, r := range got.Files {
				if name == "upgraded" && (filepath.Dir(r.Path) == TeardownUnitDir || r.Path == configRoot+"/preflight.json") {
					t.Fatal("compared replaced file with initial receipt")
				}
			}
		})
	}
}
