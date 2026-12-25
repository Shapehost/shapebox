package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeSwapFiles(t *testing.T) {
	for _, name := range []string{
		"stable", "unmanaged", "residue", "wrong_mode", "partial", "changed_original", "changed_backup", "authority", "canceled",
		"lost_data", "lost_units", "lost_config", "staged_replaced", "late_original", "late_cancel",
		"helper_sync", "node_sync", "forwarding_sync", "preflight_sync", "units_sync", "config_sync",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := rootFixture(t)
			pin := func(base string, mode os.FileMode) *os.File {
				t.Helper()
				path := filepath.Join(root, base)
				journalOK(t, os.Mkdir(path, mode))
				journalOK(t, os.Chmod(path, mode))
				f, err := os.Open(path)
				journalOK(t, err)
				t.Cleanup(func() { journalOK(t, f.Close()) })
				return f
			}
			data, units, config := pin("DATA", 0700), pin("units", 0755), pin("config", 0700)
			files := upgradeFormFiles{backups: pin("backups", 0700), units: units, config: config, forwarding: name != "unmanaged"}
			digest := hash([]byte("swap"))
			paths := []string{unitPath(helperUnitName), unitPath(nodeUnitName)}
			if files.forwarding {
				paths = append(paths, unitPath(networkUnitName))
			}
			paths = append(paths, configRoot+"/preflight.json")
			replacements := make(map[string]upgradeBackupFile)
			var live, staged, backups []string
			for _, path := range paths {
				dir, mode := units, uint32(0644)
				if filepath.Dir(path) == configRoot {
					dir, mode = config, 0600
				}
				base := filepath.Base(path)
				target := filepath.Join(dir.Name(), base)
				backup := filepath.Join(files.backups.Name(), base)
				for _, dest := range []string{target, backup} {
					journalOK(t, exclusive(dest, []byte("old "+base), os.FileMode(mode)))
				}
				live = append(live, target)
				staged = append(staged, target+".upgrade-"+digest)
				backups = append(backups, backup)
				replacements[path] = upgradeBackupFile{body: "new " + base, mode: mode}
			}
			if name == "residue" {
				journalOK(t, exclusive(staged[len(staged)-1], []byte("retain"), 0600))
			}
			journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			roots, err := lockUpgradeServiceRoots(data, units, config, units.Name(), config.Name())
			journalOK(t, err)
			defer roots.close()
			before, err := files.scan(ctx)
			journalOK(t, err)
			switch name {
			case "wrong_mode":
				replacements[paths[3]] = upgradeBackupFile{body: "invalid", mode: 0644}
			case "partial":
				journalOK(t, os.WriteFile(live[0], []byte(replacements[paths[0]].body), 0644))
				before, err = files.scan(ctx)
				journalOK(t, err)
			case "changed_original":
				journalOK(t, os.WriteFile(live[1], []byte("drift"), 0644))
			case "changed_backup":
				journalOK(t, os.WriteFile(backups[1], []byte("drift"), 0644))
			case "canceled":
				cancel()
			}
			check := func(context.Context) error {
				if name == "authority" {
					return ErrRecoveryRequired
				}
				return nil
			}
			expect := func(path, body string) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || string(got) != body {
					t.Fatalf("unexpected file %s: %q, want %q (%v)", path, got, body, err)
				}
			}
			syncs := 0
			order := append(append([]string{}, staged...), units.Name(), config.Name())
			fail := map[string]int{"helper_sync": 1, "node_sync": 2, "forwarding_sync": 3, "preflight_sync": 4, "units_sync": 5, "config_sync": 6}
			syncFile := func(f *os.File) error {
				if syncs >= len(order) || f.Name() != order[syncs] {
					t.Fatal("wrong sync order", syncs, f.Name())
				}
				if syncs < len(paths) {
					expect(staged[syncs], replacements[paths[syncs]].body)
					expect(live[syncs], "old "+filepath.Base(paths[syncs]))
				}
				syncs++
				if fail[name] == syncs {
					return unix.EIO
				}
				journalOK(t, f.Sync())
				if syncs == 1 {
					switch name {
					case "lost_data":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					case "lost_units":
						journalOK(t, unix.Flock(int(roots.units.held.Fd()), unix.LOCK_UN))
					case "lost_config":
						journalOK(t, unix.Flock(int(roots.config.held.Fd()), unix.LOCK_UN))
					case "staged_replaced":
						journalOK(t, exclusive(staged[0]+".other", []byte(replacements[paths[0]].body), 0644))
						journalOK(t, os.Rename(staged[0]+".other", staged[0]))
					case "late_original":
						journalOK(t, os.WriteFile(live[0], []byte("drift"), 0644))
					case "late_cancel":
						cancel()
					}
				}
				return nil
			}
			after, err := swapUpgradeFiles(ctx, roots, files, before, replacements, digest, check, syncFile)
			wantSyncs, prefix := fail[name], 0
			switch name {
			case "stable", "unmanaged":
				journalOK(t, err)
				if !roots.intact() {
					t.Fatal("lost service ownership after swap")
				}
				_, _, err = files.confirm(ctx, after)
				journalOK(t, err)
				wantSyncs, prefix = len(order), len(paths)
			default:
				if err != ErrRecoveryRequired || !reflect.DeepEqual(after, upgradeFormScan{}) {
					t.Fatal("returned usable swap evidence", err)
				}
				if wantSyncs > 0 {
					prefix = min(wantSyncs-1, len(paths))
				}
				switch name {
				case "lost_data", "lost_units", "lost_config", "staged_replaced", "late_original", "late_cancel":
					wantSyncs = 1
				}
			}
			if syncs != wantSyncs {
				t.Fatal("unexpected sync count", syncs, wantSyncs)
			}
			for i, path := range paths {
				body := "old " + filepath.Base(path)
				backup := body
				if i < prefix || name == "partial" && i == 0 {
					body = replacements[path].body
				}
				if name == "changed_original" && i == 1 || name == "late_original" && i == 0 {
					body = "drift"
				}
				if name == "changed_backup" && i == 1 {
					backup = "drift"
				}
				expect(live[i], body)
				expect(backups[i], backup)
				switch {
				case name == "residue" && i == len(paths)-1:
					expect(staged[i], "retain")
				case i == prefix && syncs == prefix+1:
					expect(staged[i], replacements[path].body)
				default:
					if _, err := os.Lstat(staged[i]); !os.IsNotExist(err) {
						t.Fatal("unexpected staged file", i, err)
					}
				}
			}
		})
	}
}
