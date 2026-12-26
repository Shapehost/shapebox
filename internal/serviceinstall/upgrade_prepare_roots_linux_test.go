package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrepareUpgradeRoots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned directories")
	}
	for _, name := range []string{
		"fresh", "existing", "stage_only", "backups_only", "stage_residue", "stage_symlink", "backup_symlink", "backup_mode", "backup_owner",
		"unlocked", "canceled", "authority", "stage_sync", "backup_sync", "data_sync", "late_cancel", "late_authority", "late_unlock",
		"stage_replaced", "backup_replaced", "late_residue", "data_replaced",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := filepath.Join(t.TempDir(), "data")
			journalOK(t, os.Mkdir(root, 0700))
			data, err := lockData(root)
			journalOK(t, err)
			defer data.Close()
			stagePath := filepath.Join(root, terminalStageName)
			backupPath := filepath.Join(root, upgradeBackupRootName)
			var retain string
			switch name {
			case "existing", "backups_only":
				if name == "existing" {
					journalOK(t, os.Mkdir(stagePath, 0700))
				}
				journalOK(t, os.Mkdir(backupPath, 0700))
				prior := filepath.Join(backupPath, hash([]byte("previous")))
				journalOK(t, os.Mkdir(prior, 0700))
				retain = filepath.Join(prior, "preflight.json")
			case "stage_only", "stage_residue":
				journalOK(t, os.Mkdir(stagePath, 0700))
				if name == "stage_residue" {
					retain = filepath.Join(stagePath, "marker")
				}
			case "stage_symlink":
				journalOK(t, os.Symlink("missing", stagePath))
			case "backup_symlink":
				journalOK(t, os.Symlink(t.TempDir(), backupPath))
			case "backup_mode", "backup_owner":
				journalOK(t, os.Mkdir(backupPath, 0700))
				if name == "backup_mode" {
					journalOK(t, os.Chmod(backupPath, 0755))
				} else {
					journalOK(t, os.Chown(backupPath, int(UID), int(GID)))
				}
			case "unlocked":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
			case "canceled":
				cancel()
			}
			if retain != "" {
				journalOK(t, exclusive(retain, []byte("retain"), 0600))
			}
			syncs := 0
			check := func(context.Context) error {
				if name == "authority" || name == "late_authority" && syncs == 3 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(f *os.File) error {
				t.Helper()
				if syncs >= 3 || f.Name() != []string{stagePath, backupPath, root}[syncs] {
					t.Fatal("wrong sync order")
				}
				syncs++
				if name == []string{"stage_sync", "backup_sync", "data_sync"}[syncs-1] {
					return unix.EIO
				}
				journalOK(t, f.Sync())
				if syncs == 3 {
					switch name {
					case "late_cancel":
						cancel()
					case "late_unlock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					case "stage_replaced", "backup_replaced", "data_replaced":
						path := map[string]string{"stage_replaced": stagePath, "backup_replaced": backupPath, "data_replaced": root}[name]
						journalOK(t, os.Rename(path, path+".old"))
						journalOK(t, os.Mkdir(path, 0700))
					case "late_residue":
						retain = filepath.Join(stagePath, "ack")
						journalOK(t, exclusive(retain, []byte("retain"), 0600))
					}
				}
				return nil
			}
			stage, backups, err := prepareUpgradeRoots(ctx, data, check, syncFile)
			if retain != "" {
				raw, e := os.ReadFile(retain)
				if e != nil || string(raw) != "retain" {
					t.Fatal("lost prior evidence", e)
				}
			}
			if name == "fresh" || name == "existing" || name == "stage_only" || name == "backups_only" {
				journalOK(t, err)
				defer stage.Close()
				defer backups.Close()
				if _, e := pinTerminalStage(data, stage); e != nil || syncs != 3 {
					t.Fatal("invalid staging handoff", e, syncs)
				}
				held, e := backups.Stat()
				journalOK(t, e)
				named, e := os.Lstat(backupPath)
				journalOK(t, e)
				if !held.IsDir() || held.Mode().Perm() != 0700 || !os.SameFile(held, named) {
					t.Fatal("invalid backup handoff")
				}
				return
			}
			if err != ErrRecoveryRequired || stage != nil || backups != nil {
				t.Fatal("unsafe directory handoff", err)
			}
			want := 0
			switch name {
			case "stage_sync":
				want = 1
			case "backup_sync":
				want = 2
			case "data_sync", "late_cancel", "late_authority", "late_unlock", "stage_replaced", "backup_replaced", "late_residue", "data_replaced":
				want = 3
			}
			if syncs != want {
				t.Fatal("wrong sync count", syncs, want)
			}
			if want == 0 {
				absent := stagePath
				if name == "stage_residue" || name == "stage_symlink" {
					absent = backupPath
				}
				if _, e := os.Lstat(absent); !os.IsNotExist(e) {
					t.Fatal("created directory before verification")
				}
			}
		})
	}
}
