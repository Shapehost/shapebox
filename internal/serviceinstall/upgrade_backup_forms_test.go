package serviceinstall

import (
	"fmt"
	"maps"
	"strings"
	"testing"
)

// Synthetic observations only. The caller supplies complete snapshots of the
// replaced files and their backups, not paths to read or a recovery journal.
// The exclusively staged release has no predecessor at its destination.
type upgradeBackupFile struct {
	body           string
	mode, uid, gid uint32
}

// Inspect only the gap between swap_intent and swapped. A known form says
// nothing about the order of writes, service ownership or permission to roll
// back. A partial result must never survive a failed comparison.
func inspectUpgradeBackupForms(prior upgradeReplayHistory, tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile) (map[string]bool, error) {
	disposition, err := classifyUpgradeInterruption(prior, tail)
	if err != nil || disposition != upgradeInspectBackups || tail.Records["swap_intent.json"] == "" || tail.Records["swapped.json"] != "" {
		return nil, ErrRecoveryRequired
	}
	from := tail.Proof.Installed
	to, ok := upgradedPlan(from, tail.Proof.Manifest)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	oldPreflight, newPreflight, ok := upgradedPreflights(from, to, initial)
	units := installationUnits(from)
	if !ok || len(backups) != len(units)+1 || len(live) != len(backups) {
		return nil, ErrRecoveryRequired
	}
	updated := make(map[string]bool, len(live))
	check := func(path string, old, replacement []byte, mode uint32) bool {
		before := upgradeBackupFile{body: string(old), mode: mode}
		after := upgradeBackupFile{body: string(replacement), mode: mode}
		if before == after || backups[path] != before || (live[path] != before && live[path] != after) {
			return false
		}
		updated[path] = live[path] == after
		return true
	}
	for _, unit := range units {
		path := unitPath(unit)
		before, oldOK := InstalledFileBytes(from, path)
		after, newOK := InstalledFileBytes(to, path)
		if !oldOK || !newOK || !check(path, before, after, 0644) {
			return nil, ErrRecoveryRequired
		}
	}
	if !check(configRoot+"/preflight.json", oldPreflight, newPreflight, 0600) {
		return nil, ErrRecoveryRequired
	}
	return updated, nil
}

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
			for mask := 0; mask < 1<<len(paths); mask++ {
				t.Run(fmt.Sprintf("combination-%02d", mask), func(t *testing.T) {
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
					if err != nil || !maps.Equal(got, want) || !maps.Equal(old, backups) || !maps.Equal(original, live) {
						t.Fatal("wrong file classification or changed evidence", err)
					}
				})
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
			for _, n := range []int{5, 7, 10} {
				t.Run(upgradeReplayFixture().Attempts[1].Stages[n-1], func(t *testing.T) {
					_, other := interruptedUpgradeFixture(t, f, n)
					reject(t, other, f.initial, old, target)
				})
			}
		})
	}
}
