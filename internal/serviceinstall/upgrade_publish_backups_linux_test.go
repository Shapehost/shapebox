package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPublishUpgradeBackups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned service files")
	}
	for _, name := range []string{
		"stable", "unmanaged", "existing", "residue", "backup_mode", "backup_owner", "unit_mode", "unit_bytes",
		"preflight_bytes", "wrong_initial", "forwarding", "canceled", "authority",
		"forwarding_sync", "helper_sync", "node_sync", "preflight_sync", "directory_sync",
		"late_cancel", "late_authority", "live_replaced", "backup_replaced", "backup_changed", "directory_replaced", "late_extra",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f, catalog := archivedUpgradeFixture(t)
			p := f.e.Installed
			if name != "unmanaged" {
				p.Config.ManagedIPv4Forwarding = true
				p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
				p = SealPlan(p)
				f.e.Installed = p
				f.b.FromPlanSHA256 = p.Digest
				initialUpgradeFixture(t, f, catalog)
			}
			const preflight = configRoot + "/preflight.json"
			source, err := DeriveTeardownFile(p, preflight, []byte(f.initial.HelperPreflight))
			journalOK(t, err)
			original := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				preflight:                {body: string(source), mode: 0600},
			}
			if p.Forwarding != nil {
				original[unitPath(networkUnitName)] = upgradeBackupFile{body: p.Forwarding.Unit, mode: 0644}
			}
			files := *pinnedUpgradeFormFixture(t, nil, original)
			files.forwarding = p.Forwarding != nil
			proof := upgradeHistoricalProof{f.e, f.now}
			initial := f.initial
			base := files.backups.Name()
			backup := filepath.Join(base, helperUnitName)
			unit := filepath.Join(files.units.Name(), helperUnitName)
			config := filepath.Join(files.config.Name(), "preflight.json")
			var retain string
			switch name {
			case "existing":
				retain = backup
			case "residue":
				retain = filepath.Join(base, "unknown")
			case "backup_mode":
				journalOK(t, files.backups.Chmod(0755))
			case "backup_owner":
				journalOK(t, files.backups.Chown(int(UID), -1))
			case "unit_mode":
				journalOK(t, os.Chmod(unit, 0664))
			case "unit_bytes":
				journalOK(t, os.WriteFile(unit, []byte("changed"), 0644))
			case "preflight_bytes":
				journalOK(t, os.WriteFile(config, []byte("{}"), 0600))
			case "wrong_initial":
				initial.HelperPreflight += " "
			case "forwarding":
				files.forwarding = false
			case "canceled":
				cancel()
			}
			if retain != "" {
				journalOK(t, exclusive(retain, []byte("keep"), 0600))
			}
			order := append(installationUnits(p), "preflight.json")
			fail := map[string]int{"forwarding_sync": 1, "helper_sync": 2, "node_sync": 3, "preflight_sync": 4, "directory_sync": 5}
			syncs, checks := 0, 0
			check := func(context.Context) error {
				checks++
				if name == "authority" || name == "late_authority" && syncs == len(order)+1 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(file *os.File) error {
				t.Helper()
				if checks == 0 || syncs > len(order) {
					t.Fatal("unauthorized or repeated backup sync")
				}
				want := base
				if syncs < len(order) {
					want = filepath.Join(base, order[syncs])
				}
				got, err := file.Stat()
				journalOK(t, err)
				named, err := os.Lstat(want)
				journalOK(t, err)
				if !os.SameFile(got, named) {
					t.Fatal("unexpected sync descriptor", syncs)
				}
				syncs++
				if syncs == fail[name] {
					return unix.EIO
				}
				journalOK(t, file.Sync())
				if syncs == len(order)+1 {
					switch name {
					case "late_cancel":
						cancel()
					case "live_replaced", "backup_replaced":
						path := unit
						if name == "backup_replaced" {
							path = backup
						}
						journalOK(t, exclusive(path+".new", []byte(p.HelperUnit), 0644))
						journalOK(t, os.Rename(path+".new", path))
					case "backup_changed":
						journalOK(t, os.WriteFile(backup, []byte("bad"), 0644))
					case "directory_replaced":
						journalOK(t, os.Rename(base, filepath.Join(t.TempDir(), "moved")))
						journalOK(t, os.Mkdir(base, 0700))
					case "late_extra":
						journalOK(t, exclusive(filepath.Join(base, "other"), []byte("keep"), 0600))
					}
				}
				return nil
			}
			got, err := publishUpgradeBackups(ctx, files, proof, initial, check, syncFile)
			if name == "stable" || name == "unmanaged" {
				journalOK(t, err)
				before, live, err := files.confirm(ctx, got)
				journalOK(t, err)
				if syncs != len(order)+1 || !maps.Equal(before, original) || !maps.Equal(live, original) {
					t.Fatal("incomplete or incorrect backup")
				}
				if retry, err := publishUpgradeBackups(ctx, files, proof, initial, check, syncFile); err != ErrRecoveryRequired || !reflect.DeepEqual(retry, upgradeFormScan{}) {
					t.Fatal("reused a completed backup")
				}
				_, _, err = files.confirm(ctx, got)
				journalOK(t, err)
				return
			}
			if err != ErrRecoveryRequired || !reflect.DeepEqual(got, upgradeFormScan{}) {
				t.Fatal("failed publication returned usable evidence", err)
			}
			want := fail[name]
			switch name {
			case "late_cancel", "late_authority", "live_replaced", "backup_replaced", "backup_changed", "directory_replaced", "late_extra":
				want = len(order) + 1
			}
			if syncs != want {
				t.Fatal("unexpected sync count", syncs, want)
			}
			entries, err := os.ReadDir(base)
			journalOK(t, err)
			if retain != "" {
				raw, err := os.ReadFile(retain)
				journalOK(t, err)
				if len(entries) != 1 || string(raw) != "keep" {
					t.Fatal("changed pre-existing backup evidence")
				}
			} else if want == 0 && len(entries) != 0 {
				t.Fatal("wrote backups before validating all sources")
			}
			if fail[name] != 0 {
				for _, leaf := range order[:min(want, len(order))] {
					key := unitPath(leaf)
					if leaf == "preflight.json" {
						key = preflight
					}
					raw, err := os.ReadFile(filepath.Join(base, leaf))
					journalOK(t, err)
					if string(raw) != original[key].body {
						t.Fatal("changed uncertain backup", leaf)
					}
				}
			}
		})
	}
}
