package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeFormFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create root-owned upgrade files")
	}
	for _, name := range []string{
		"forwarding", "ordinary", "cancel", "nil backup pin", "closed unit pin", "regular config pin", "aliased pin", "replaced pin",
		"backup directory mode", "unit directory mode", "config directory mode",
		"backup directory owner", "unit directory group", "config directory owner",
		"unknown backup", "unexpected forwarding backup", "missing backup", "missing unit", "missing preflight",
		"backup owner", "unit group", "preflight owner", "backup mode", "unit mode", "preflight mode",
		"empty backup", "oversize unit", "oversize preflight", "backup symlink", "unit hard link", "preflight symlink",
	} {
		t.Run(name, func(t *testing.T) {
			pin := func(path string) *os.File {
				t.Helper()
				f, err := os.Open(path)
				journalOK(t, err)
				t.Cleanup(func() { f.Close() })
				return f
			}
			dir := func(mode os.FileMode) *os.File {
				t.Helper()
				path := filepath.Join(t.TempDir(), "files")
				journalOK(t, os.Mkdir(path, mode))
				d := pin(path)
				journalOK(t, d.Chmod(mode))
				return d
			}
			files := upgradeFormFiles{backups: dir(0700), units: dir(0755), config: dir(0700), forwarding: true}
			const preflight = configRoot + "/preflight.json"
			wantOld := make(map[string]upgradeBackupFile)
			wantLive := make(map[string]upgradeBackupFile)
			write := func(path, body string, mode uint32) {
				t.Helper()
				journalOK(t, os.WriteFile(path, []byte(body), os.FileMode(mode)))
				journalOK(t, os.Chmod(path, os.FileMode(mode)))
			}
			add := func(path string, live *os.File, mode uint32) {
				t.Helper()
				base := filepath.Base(path)
				old, current := "old "+base+"\n", "new "+base+"\n"
				if path == preflight {
					current = strings.Repeat("x", maxJSON)
				}
				write(filepath.Join(files.backups.Name(), base), old, mode)
				write(filepath.Join(live.Name(), base), current, mode)
				wantOld[path] = upgradeBackupFile{body: old, mode: mode}
				wantLive[path] = upgradeBackupFile{body: current, mode: mode}
			}
			add(unitPath(helperUnitName), files.units, 0644)
			add(unitPath(nodeUnitName), files.units, 0644)
			add(preflight, files.config, 0600)
			if name == "ordinary" {
				files.forwarding = false
			} else {
				add(unitPath(networkUnitName), files.units, 0644)
			}
			// Only the dedicated backup directory has an exact inventory.
			write(filepath.Join(files.units.Name(), "other.service"), "other", 0644)
			write(filepath.Join(files.config.Name(), "other.json"), "{}", 0600)
			backup := filepath.Join(files.backups.Name(), helperUnitName)
			unit := filepath.Join(files.units.Name(), networkUnitName)
			config := filepath.Join(files.config.Name(), "preflight.json")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "forwarding", "ordinary":
				// Reusing the same pins must not consume directory offsets.
				for range 2 {
					old, live, err := files.observe(ctx)
					journalOK(t, err)
					if !maps.Equal(old, wantOld) || !maps.Equal(live, wantLive) {
						t.Fatal("wrong canonical paths, bytes or metadata")
					}
				}
				return
			case "cancel":
				cancel()
			case "nil backup pin":
				files.backups = nil
			case "closed unit pin":
				journalOK(t, files.units.Close())
			case "regular config pin":
				files.config = pin(config)
			case "aliased pin":
				files.config = pin(files.backups.Name())
			case "replaced pin":
				path := files.config.Name()
				journalOK(t, os.Rename(path, path+".old"))
				journalOK(t, os.Mkdir(path, 0700))
				write(config, wantLive[preflight].body, 0600)
			case "backup directory mode":
				journalOK(t, files.backups.Chmod(0755))
			case "unit directory mode":
				journalOK(t, files.units.Chmod(0700))
			case "config directory mode":
				journalOK(t, files.config.Chmod(0755))
			case "backup directory owner":
				journalOK(t, files.backups.Chown(int(UID), -1))
			case "unit directory group":
				journalOK(t, files.units.Chown(-1, int(GID)))
			case "config directory owner":
				journalOK(t, files.config.Chown(int(UID), -1))
			case "unknown backup":
				write(filepath.Join(files.backups.Name(), "unexpected"), "unknown", 0600)
			case "unexpected forwarding backup":
				files.forwarding = false
				journalOK(t, os.Remove(unit))
			case "missing backup":
				journalOK(t, os.Remove(backup))
			case "missing unit":
				journalOK(t, os.Remove(unit))
			case "missing preflight":
				journalOK(t, os.Remove(config))
			case "backup owner":
				journalOK(t, os.Chown(backup, int(UID), -1))
			case "unit group":
				journalOK(t, os.Chown(unit, -1, int(GID)))
			case "preflight owner":
				journalOK(t, os.Chown(config, int(UID), -1))
			case "backup mode":
				journalOK(t, os.Chmod(backup, 0600))
			case "unit mode":
				journalOK(t, os.Chmod(unit, 0664))
			case "preflight mode":
				journalOK(t, os.Chmod(config, 0644))
			case "empty backup":
				journalOK(t, os.Truncate(backup, 0))
			case "oversize unit":
				journalOK(t, os.Truncate(unit, maxJSON+1))
			case "oversize preflight":
				journalOK(t, os.Truncate(config, maxJSON+1))
			case "backup symlink":
				journalOK(t, os.Remove(backup))
				journalOK(t, os.Symlink(filepath.Join(files.units.Name(), helperUnitName), backup))
			case "unit hard link":
				journalOK(t, os.Link(unit, filepath.Join(files.units.Name(), "alias")))
			case "preflight symlink":
				journalOK(t, os.Remove(config))
				journalOK(t, os.Symlink(filepath.Join(files.backups.Name(), "preflight.json"), config))
			default:
				t.Fatal("unknown fixture")
			}
			if old, live, err := files.observe(ctx); err != ErrRecoveryRequired || old != nil || live != nil {
				t.Fatalf("invalid files returned %d backups, %d live files and error %v", len(old), len(live), err)
			}
		})
	}
}
