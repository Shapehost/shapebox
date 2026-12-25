package serviceinstall

import (
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestUpgradeRollbackForms(t *testing.T) {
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
			const preflight = configRoot + "/preflight.json"
			source, err := DeriveTeardownFile(p, preflight, []byte(f.initial.HelperPreflight))
			if err != nil {
				t.Fatal(err)
			}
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
			// Derive the replacement bytes independently of the plan renderer.
			target := maps.Clone(old)
			for path, file := range target {
				file.body = strings.ReplaceAll(file.body, p.Agent.SHA256, f.b.TargetAgentSHA256)
				target[path] = file
			}

			for _, n := range []int{6, 7, 8, 9} {
				prior, tail := interruptedUpgradeFixture(t, f, n)
				last := upgradeReplayFixture().Attempts[1].Stages[n-1]
				tail.Records["rollback_intent.json"] = string(upgradeJSON(t, upgradeJournalStage{
					Stage:          "rollback_intent",
					Binding:        upgradeReplayBinding{FromReceiptSHA256: f.b.FromReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: f.b.AuthorizationSHA256},
					PreviousSHA256: hash([]byte(tail.Records[last+".json"])),
				}))
				check := func(t *testing.T, backups, live map[string]upgradeBackupFile, want map[string]bool) {
					t.Helper()
					before, current, journal := maps.Clone(backups), maps.Clone(live), maps.Clone(tail.Records)
					got, err := inspectUpgradeRollbackForms(prior, tail, f.initial, backups, live)
					if !maps.Equal(before, backups) || !maps.Equal(current, live) || !maps.Equal(journal, tail.Records) {
						t.Fatal("rollback inspection modified evidence")
					}
					if want == nil {
						if err != ErrRecoveryRequired || got != nil {
							t.Fatal("ambiguous rollback returned a result", got, err)
						}
					} else if err != nil || !maps.Equal(got, want) {
						t.Fatal("wrong rollback classification", got, err)
					}
				}
				for mask := 0; mask < 1<<len(paths); mask++ {
					t.Run(fmt.Sprintf("%s/combination-%02d", last, mask), func(t *testing.T) {
						live := maps.Clone(old)
						want := make(map[string]bool)
						for i, path := range paths {
							want[path] = mask&(1<<i) != 0
							if want[path] {
								live[path] = target[path]
							}
						}
						check(t, maps.Clone(old), live, want)
					})
				}
				if n != 7 {
					continue
				}
				checkUpgradeRollbackFileRefusals(t, paths, old, target, check)
			}
		})
	}
}

func checkUpgradeRollbackFileRefusals(t *testing.T, paths []string, old, target map[string]upgradeBackupFile,
	check func(*testing.T, map[string]upgradeBackupFile, map[string]upgradeBackupFile, map[string]bool)) {
	// Restoring the original live file must preserve its backup.
	// Exercise both sides of each rename and fail closed even if
	// all the other entries still match.
	for _, restored := range []bool{false, true} {
		for _, path := range paths {
			t.Run(fmt.Sprintf("restored-%t%s", restored, path), func(t *testing.T) {
				live := maps.Clone(target)
				if restored {
					live[path] = old[path]
				}
				for _, side := range []string{"backup", "live"} {
					for _, fault := range []string{"missing", "extra", "body", "mode", "uid", "gid"} {
						t.Run(side+"/"+fault, func(t *testing.T) {
							backups, files := maps.Clone(old), maps.Clone(live)
							m := backups
							if side == "live" {
								m = files
							}
							v := m[path]
							switch fault {
							case "missing":
								delete(m, path)
							case "extra":
								m[configRoot+"/node.json"] = v
							case "body":
								v.body += " "
								m[path] = v
							case "mode":
								v.mode |= 0020
								m[path] = v
							case "uid":
								v.uid = UID
								m[path] = v
							case "gid":
								v.gid = GID
								m[path] = v
							}
							check(t, backups, files, nil)
						})
					}
				}
				backups := maps.Clone(old)
				backups[path] = target[path]
				check(t, backups, live, nil)
			})
		}
	}
	check(t, nil, old, nil)
	check(t, map[string]upgradeBackupFile{}, old, nil)
	check(t, old, nil, nil)
}
