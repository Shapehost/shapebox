package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeFreezeLocked(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned DATA fixture")
	}
	const (
		prepared  = "check intent check"
		attempted = prepared + " freeze"
		inspected = attempted + " inventory"
		owned     = inspected + " owner"
		released  = owned + " thaw"
		drained   = released + " drained"
		complete  = drained + " revalidate"
	)
	for _, tc := range []struct{ name, at, want string }{
		{"success", "", complete},
		{"shared", "", ""},
		{"unlocked", "", ""},
		{"wrong device", "", ""},
		{"wrong inode", "", ""},
		{"wrong installer path", "", ""},
		{"wrong snapshot path", "", ""},
		{"other directory", "", ""},
		{"replace DATA", "inventory", inspected},
		{"change DATA", "owner", owned},
		{"unlock at check", "check", "check"},
		{"unlock at intent", "intent", "check intent"},
		{"unlock at recheck", "recheck", prepared},
		{"unlock at freeze", "freeze", attempted},
		{"unlock at inventory", "inventory", inspected},
		{"unlock at owner", "owner", owned},
		{"unlock at thaw", "thaw", released},
		{"unlock at drain", "drained", drained},
		{"unlock at revalidation", "revalidate", complete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "DATA")
			journalOK(t, os.Mkdir(path, 0700))
			data, err := os.Open(path)
			journalOK(t, err)
			defer data.Close()
			fd := int(data.Fd())
			var st unix.Stat_t
			journalOK(t, unix.Fstat(fd, &st))
			var installed Plan
			installed.Config.Installer.DataDir, installed.Snapshot.DataDir = path, path
			installed.Snapshot.DataDevice, installed.Snapshot.DataInode = uint64(st.Dev), st.Ino
			lock := unix.LOCK_EX
			switch tc.name {
			case "shared":
				lock = unix.LOCK_SH
			case "unlocked":
				lock = 0
			case "wrong device":
				installed.Snapshot.DataDevice++
			case "wrong inode":
				installed.Snapshot.DataInode++
			case "wrong installer path":
				installed.Config.Installer.DataDir += ".other"
			case "wrong snapshot path":
				installed.Snapshot.DataDir += ".other"
			case "other directory":
				installed.Config.Installer.DataDir, installed.Snapshot.DataDir = path+".other", path+".other"
			}
			if lock != 0 {
				journalOK(t, unix.Flock(fd, lock|unix.LOCK_NB))
			}
			var calls []string
			step := func(name string) func(context.Context) error {
				return func(context.Context) error {
					at := name
					if name == "check" && len(calls) != 0 {
						at = "recheck"
					}
					calls = append(calls, name)
					if tc.at == at {
						switch tc.name {
						case "replace DATA":
							// Keep both the original descriptor and its exclusive lock.
							journalOK(t, os.Rename(path, path+".old"))
							journalOK(t, os.Mkdir(path, 0700))
						case "change DATA":
							// Preserve path and inode but invalidate the original stamp.
							journalOK(t, os.Mkdir(filepath.Join(path, "unexpected"), 0700))
						default:
							journalOK(t, unix.Flock(fd, unix.LOCK_UN))
						}
					}
					return nil
				}
			}
			w := upgradeFreezeWindow{
				check: step("check"), intent: step("intent"), freeze: step("freeze"), inventory: step("inventory"),
				owner: step("owner"), thaw: step("thaw"), drained: step("drained"), revalidate: step("revalidate"),
			}
			err = w.runLocked(t.Context(), data, installed)
			wantErr := error(ErrRecoveryRequired)
			if tc.name == "success" {
				wantErr = nil
			}
			if err != wantErr || strings.Join(calls, " ") != tc.want {
				t.Fatalf("got %v and %v, want %v and %q", err, calls, wantErr, tc.want)
			}
		})
	}
}
