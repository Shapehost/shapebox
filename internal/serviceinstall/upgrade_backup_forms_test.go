package serviceinstall

import (
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestUpgradeBackupForms(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		t.Run(fmt.Sprintf("forwarding-%t", forwarding), func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			p := f.e.Installed
			if forwarding {
				p.Config.ManagedIPv4Forwarding = true
				p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
				p = SealPlan(p)
				f.e.Installed = p
				f.b.FromPlanSHA256 = p.Digest
				initialUpgradeFixture(t, f, catalog)
			}
			prior, tail := interruptedUpgradeFixture(t, f, 6) // swap_intent
			const preflight = configRoot + "/preflight.json"
			source, err := DeriveTeardownFile(p, preflight, []byte(f.initial.HelperPreflight))
			if err != nil {
				t.Fatal(err)
			}
			// Construct observations independently of the target renderer.
			paths := []string{unitPath(helperUnitName), unitPath(nodeUnitName), preflight}
			old := map[string]upgradeBackupFile{
				paths[0]:  {body: p.HelperUnit, mode: 0644},
				paths[1]:  {body: p.NodeUnit, mode: 0644},
				preflight: {body: string(source), mode: 0600},
			}
			if forwarding {
				path := unitPath(networkUnitName)
				paths = append(paths, path)
				old[path] = upgradeBackupFile{body: p.Forwarding.Unit, mode: 0644}
			}
			target := maps.Clone(old)
			for path, file := range target {
				file.body = strings.ReplaceAll(file.body, p.Agent.SHA256, f.b.TargetAgentSHA256)
				target[path] = file
			}
			t.Run("fresh originals comparison", func(t *testing.T) {
				got, err := compareUpgradeFileRecords(tail.Proof, nil, f.initial, old, old, false)
				if err != nil || len(got) != len(old) {
					t.Fatal("missing original forms", err)
				}
				for path := range old {
					if changed, ok := got[path]; !ok || changed {
						t.Fatal("misclassified original form")
					}
				}
				reject := func(proof upgradeHistoricalProof, initial upgradeInitialInstall, live map[string]upgradeBackupFile) {
					t.Helper()
					if got, err := compareUpgradeFileRecords(proof, nil, initial, old, live, false); err != ErrRecoveryRequired || got != nil {
						t.Fatal("reused an earlier comparison or returned partial forms", err)
					}
				}
				bad := tail.Proof
				bad.Manifest.Files = nil
				reject(bad, f.initial, old)
				initial := f.initial
				initial.HelperPreflight += " "
				reject(tail.Proof, initial, old)
				mixed := maps.Clone(old)
				mixed[preflight] = target[preflight]
				reject(tail.Proof, f.initial, mixed)
			})
			for _, n := range []int{4, 5, 6, 7, 8, 9} {
				prior, tail := interruptedUpgradeFixture(t, f, n)
				for mask := 0; mask < 1<<len(paths); mask++ {
					t.Run(fmt.Sprintf("%s/combination-%02d", upgradeReplayFixture().Attempts[1].Stages[n-1], mask), func(t *testing.T) {
						live := maps.Clone(old)
						want := make(map[string]bool)
						for i, path := range paths {
							want[path] = mask&(1<<i) != 0
							if want[path] {
								live[path] = target[path]
							}
						}
						backups, original := maps.Clone(old), maps.Clone(live)
						got, err := inspectUpgradeBackupForms(prior, tail, f.initial, backups, live)
						if !maps.Equal(old, backups) || !maps.Equal(original, live) {
							t.Fatal("changed evidence")
						}
						if (n < 6 && mask != 0) || (n > 6 && mask != (1<<len(paths))-1) {
							if err != ErrRecoveryRequired || got != nil {
								t.Fatal("accepted file form inconsistent with stage", got, err)
							}
							return
						}
						if err != nil || !maps.Equal(got, want) {
							t.Fatal("wrong file classification or changed evidence", err)
						}
					})
				}
			}
			reject := func(t *testing.T, tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile) {
				t.Helper()
				before, current := maps.Clone(backups), maps.Clone(live)
				got, err := inspectUpgradeBackupForms(prior, tail, initial, backups, live)
				if err != ErrRecoveryRequired || got != nil || !maps.Equal(before, backups) || !maps.Equal(current, live) {
					t.Fatal("ambiguous evidence classified or modified", err)
				}
			}
			for _, side := range []string{"backup", "live"} {
				for _, fault := range []string{"missing", "extra", "unknown path", "altered", "wrong mode", "wrong user", "wrong group", "swapped units"} {
					t.Run(side+"/"+fault, func(t *testing.T) {
						backups, live := maps.Clone(old), maps.Clone(target)
						files := backups
						if side == "live" {
							files = live
						}
						path := paths[len(paths)-1]
						file := files[path]
						switch fault {
						case "missing":
							delete(files, path)
						case "extra":
							files[networkConfigPath] = file
						case "unknown path":
							delete(files, path)
							files[configRoot+"/node.json"] = file
						case "altered":
							file.body += " "
							files[path] = file
						case "wrong mode":
							file.mode |= 0020
							files[path] = file
						case "wrong user":
							file.uid = UID
							files[path] = file
						case "wrong group":
							file.gid = GID
							files[path] = file
						case "swapped units":
							files[paths[0]], files[paths[1]] = files[paths[1]], files[paths[0]]
						}
						reject(t, tail, f.initial, backups, live)
					})
				}
			}
			t.Run("replacement as backup", func(t *testing.T) { reject(t, tail, f.initial, target, old) })
			t.Run("changed original preflight", func(t *testing.T) {
				initial := f.initial
				initial.HelperPreflight += " "
				reject(t, tail, initial, old, target)
			})
			t.Run("installed release below data floor", func(t *testing.T) {
				risk := tail
				risk.Proof.DataFloor = "v1.4.0"
				if disposition, err := classifyUpgradeInterruption(prior, risk); err != nil || disposition != upgradeRetainStateRisk {
					t.Fatal("expected blocked rollback fixture", disposition, err)
				}
				reject(t, risk, f.initial, old, target)
			})
			t.Run("unexpected pending marker", func(t *testing.T) {
				pending := tail
				pending.Pending = upgradeMarkerPresent
				reject(t, pending, f.initial, old, target)
			})
			for _, n := range []int{1, 2, 3, 10, 11, 12, 13} {
				t.Run(upgradeReplayFixture().Attempts[1].Stages[n-1], func(t *testing.T) {
					_, other := interruptedUpgradeFixture(t, f, n)
					reject(t, other, f.initial, old, target)
				})
			}
		})
	}
}
