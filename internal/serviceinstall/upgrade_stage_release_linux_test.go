package serviceinstall

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStageUpgradeRelease(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned release fixtures")
	}
	for _, name := range []string{
		"stable", "large", "existing", "empty", "symlink", "old_digest", "wrong_size", "wrong_bytes",
		"source_mode", "source_owner", "source_link", "old_bytes", "canceled", "authority",
		"file_sync", "directory_sync", "parent_sync", "late_cancel", "late_authority",
		"old_replaced", "source_changed", "target_replaced", "target_corrupt", "extra",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := newUpgradeFixture(t)
			opt := upgradeFixtureOpt(t)
			old := fixtureInstalledAgent(t, opt, f)
			parent := filepath.Dir(filepath.Dir(old))
			body := []byte("new")
			if name == "large" {
				body = bytes.Repeat([]byte("new"), 100001)
			}
			digest, size := hash(body), int64(len(body))
			target := filepath.Join(parent, digest)
			agent := filepath.Join(target, "node-agent")
			sourcePath := filepath.Join(t.TempDir(), "source")
			journalOK(t, exclusive(sourcePath, body, 0555))
			stat := func(path string) unix.Stat_t {
				t.Helper()
				var st unix.Stat_t
				journalOK(t, unix.Lstat(path, &st))
				return st
			}
			replace := func(path string, data []byte) {
				t.Helper()
				journalOK(t, exclusive(path+".new", data, 0555))
				journalOK(t, os.Rename(path+".new", path))
			}
			switch name {
			case "existing":
				upgradeFixtureReleaseDir(t, target)
				journalOK(t, exclusive(agent, body, 0555))
			case "empty":
				upgradeFixtureReleaseDir(t, target)
			case "symlink":
				journalOK(t, os.Symlink(filepath.Dir(old), target))
			case "old_digest":
				digest = f.e.Installed.Agent.SHA256
				replace(sourcePath, []byte("old"))
			case "wrong_size":
				size++
			case "wrong_bytes":
				replace(sourcePath, []byte("bad"))
			case "source_mode":
				journalOK(t, os.Chmod(sourcePath, 0664))
			case "source_owner":
				journalOK(t, os.Chown(sourcePath, int(UID), 0))
			case "source_link":
				journalOK(t, os.Link(sourcePath, sourcePath+".link"))
			case "old_bytes":
				replace(old, []byte("bad"))
			case "canceled":
				cancel()
			}
			original := interruptedStamp(stat(old))
			var preexisting unix.Stat_t
			absent := unix.Lstat(target, &preexisting) == unix.ENOENT
			source, err := os.Open(sourcePath)
			journalOK(t, err)
			defer source.Close()
			_, err = source.Seek(1, io.SeekStart)
			journalOK(t, err)

			syncs, checks := 0, 0
			check := func(context.Context) error {
				checks++
				if name == "authority" || name == "late_authority" && syncs == 3 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(file *os.File) error {
				t.Helper()
				if checks == 0 || syncs >= 3 {
					t.Fatal("unapproved or repeated sync")
				}
				var st unix.Stat_t
				journalOK(t, unix.Fstat(int(file.Fd()), &st))
				want := stat([]string{agent, target, parent}[syncs])
				if st.Dev != want.Dev || st.Ino != want.Ino {
					t.Fatal("out of order or wrong sync descriptor", syncs)
				}
				syncs++
				if name == []string{"file_sync", "directory_sync", "parent_sync"}[syncs-1] {
					return unix.EIO
				}
				journalOK(t, file.Sync())
				switch {
				case name == "old_replaced" && syncs == 1:
					replace(old, []byte("old"))
				case name == "source_changed" && syncs == 1:
					journalOK(t, os.Chmod(sourcePath, 0666))
				case name == "target_replaced" && syncs == 2:
					replace(agent, body)
				case name == "target_corrupt" && syncs == 3:
					journalOK(t, os.WriteFile(agent, []byte("bad"), 0555))
				case name == "extra" && syncs == 3:
					journalOK(t, exclusive(agent+".extra", nil, 0600))
				case name == "late_cancel" && syncs == 3:
					cancel()
				}
				return nil
			}
			got, err := stageUpgradeRelease(ctx, opt, source, f.e.Installed, digest, size, check, syncFile)
			if offset, e := source.Seek(0, io.SeekCurrent); e != nil || offset != 1 {
				t.Fatal("source descriptor moved or closed", offset, e)
			}
			if name != "old_replaced" && interruptedStamp(stat(old)) != original {
				t.Fatal("changed original executable")
			}
			if name == "stable" || name == "large" {
				journalOK(t, err)
				st := stat(agent)
				raw, err := os.ReadFile(agent)
				journalOK(t, err)
				if syncs != 3 || got != interruptedStamp(st) || !bytes.Equal(raw, body) ||
					st.Mode != unix.S_IFREG|0555 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 ||
					stat(target).Mode != unix.S_IFDIR|0755 {
					t.Fatal("invalid staged release or incomplete durability evidence")
				}
				return
			}
			if err != ErrRecoveryRequired || got != (upgradeJournalStamp{}) {
				t.Fatal("unsafe staging result", got, err)
			}
			switch name {
			case "file_sync", "directory_sync", "parent_sync", "late_cancel", "late_authority",
				"old_replaced", "source_changed", "target_replaced", "target_corrupt", "extra":
				want := 3
				switch name {
				case "file_sync", "old_replaced", "source_changed":
					want = 1
				case "directory_sync", "target_replaced":
					want = 2
				}
				if syncs != want || stat(agent).Size != size {
					t.Fatal("did not reach failure or removed ambiguous release", syncs)
				}
			default:
				if syncs != 0 {
					t.Fatal("synced after preflight refusal")
				}
				if absent {
					if _, err := os.Lstat(target); !os.IsNotExist(err) {
						t.Fatal("published despite refusal")
					}
				} else if interruptedStamp(stat(target)) != interruptedStamp(preexisting) {
					t.Fatal("changed existing release")
				}
			}
		})
	}
}
