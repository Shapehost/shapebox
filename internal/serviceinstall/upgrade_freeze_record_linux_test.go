package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeFreezeRecord(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned freeze intent fixture")
	}
	for _, name := range []string{
		"directory sync failure", "identical replacement", "minimum", "maximum", "empty", "oversize", "cancel write", "cancel read",
		"directory mode", "directory owner", "directory group", "replaced before write", "replaced before read",
		"extra before write", "extra before read", "missing", "torn", "trailing", "different",
		"file mode", "file owner", "file group", "hard link", "symbolic link", "subdirectory",
	} {
		t.Run(name, func(t *testing.T) {
			base, err := os.MkdirTemp("/run", "sb-freeze-")
			journalOK(t, err)
			defer os.RemoveAll(base)
			path := filepath.Join(base, "attempt")
			journalOK(t, os.Mkdir(path, 0700))
			dir, err := os.Open(path)
			journalOK(t, err)
			defer dir.Close()
			file := filepath.Join(path, "freeze-intent.json")
			other := filepath.Join(base, "other")
			raw := []byte("original intent")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var pin *freezeIntentFile
			write := func(ctx context.Context, dir *os.File, raw []byte) error {
				created, err := writeFreezeIntent(ctx, dir, raw)
				if err == nil {
					pin = created
					t.Cleanup(func() { journalOK(t, created.file.Close()) })
				} else if created != nil {
					t.Fatal("failed write returned a pin")
				}
				return err
			}
			verify := func(ctx context.Context, dir *os.File, raw []byte) error {
				if pin == nil {
					_, err := readFreezeIntent(ctx, dir, raw)
					return err
				}
				return pin.verify(ctx, dir)
			}
			refuse := func(err error) {
				t.Helper()
				if err != ErrRecoveryRequired {
					t.Fatalf("expected recovery refusal, got %v", err)
				}
			}
			absent := func(file string) {
				t.Helper()
				if _, err := os.Lstat(file); !os.IsNotExist(err) {
					t.Fatalf("unexpected intent at %s: %v", file, err)
				}
			}
			unchanged := func(want []byte) {
				t.Helper()
				got, err := os.ReadFile(file)
				journalOK(t, err)
				if !bytes.Equal(got, want) {
					t.Fatal("intent bytes changed")
				}
			}
			switch name {
			case "minimum":
				raw = []byte{1}
			case "maximum":
				raw = bytes.Repeat([]byte{1}, 8192)
			case "empty":
				raw = nil
			case "oversize":
				raw = bytes.Repeat([]byte{1}, 8193)
			case "cancel write":
				cancel()
			case "directory mode":
				journalOK(t, os.Chmod(path, 0750))
			case "directory owner":
				journalOK(t, os.Chown(path, 1, 0))
			case "directory group":
				journalOK(t, os.Chown(path, 0, 1))
			case "replaced before write":
				journalOK(t, os.Rename(path, other))
				journalOK(t, os.Mkdir(path, 0700))
			case "extra before write":
				journalOK(t, os.WriteFile(filepath.Join(path, "extra"), raw, 0600))
				// The caller may have already enumerated the directory.
				_, err := dir.Readdirnames(-1)
				journalOK(t, err)
			}
			switch name {
			case "empty", "oversize", "cancel write", "directory mode", "directory owner", "directory group", "replaced before write", "extra before write":
				refuse(write(ctx, dir, raw))
				absent(file)
				if name == "replaced before write" {
					absent(filepath.Join(other, "freeze-intent.json"))
				}
				return
			case "directory sync failure":
				fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				journalOK(t, err)
				view := os.NewFile(uintptr(fd), path)
				defer view.Close()
				refuse(write(ctx, view, raw))
				unchanged(raw)
				refuse(write(ctx, dir, raw))
				return
			case "missing":
				refuse(verify(ctx, dir, raw))
				absent(file)
				return
			case "torn", "trailing", "different":
				bad := bytes.Clone(raw)
				switch name {
				case "torn":
					bad = bad[:len(bad)-1]
				case "trailing":
					bad = append(bad, 0)
				case "different":
					bad[0] ^= 1
				}
				journalOK(t, os.WriteFile(file, bad, 0600))
				refuse(verify(ctx, dir, raw))
				refuse(write(ctx, dir, raw))
				unchanged(bad)
				return
			case "symbolic link":
				journalOK(t, os.WriteFile(other, raw, 0600))
				journalOK(t, os.Symlink(other, file))
				refuse(verify(ctx, dir, raw))
				refuse(write(ctx, dir, raw))
				target, err := os.Readlink(file)
				journalOK(t, err)
				if target != other {
					t.Fatal("link changed")
				}
				unchanged(raw)
				return
			case "subdirectory":
				journalOK(t, os.Mkdir(file, 0700))
				refuse(verify(ctx, dir, raw))
				refuse(write(ctx, dir, raw))
				return
			}

			journalOK(t, write(ctx, dir, raw))
			var st unix.Stat_t
			journalOK(t, unix.Lstat(file, &st))
			if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
				t.Fatal("unexpected intent ownership, links or mode")
			}
			unchanged(raw)
			switch name {
			case "minimum", "maximum":
				journalOK(t, verify(ctx, dir, raw))
				refuse(write(ctx, dir, raw))
				refuse(write(ctx, dir, []byte("replacement")))
				unchanged(raw)
				var now unix.Stat_t
				journalOK(t, unix.Lstat(file, &now))
				if now.Ino != st.Ino || now.Ctim != st.Ctim {
					t.Fatal("duplicate write touched original intent")
				}
				reopened, err := os.Open(path)
				journalOK(t, err)
				defer reopened.Close()
				journalOK(t, verify(ctx, reopened, raw))
				return
			case "identical replacement":
				journalOK(t, os.WriteFile(other, raw, 0600))
				journalOK(t, os.Rename(other, file))
			case "cancel read":
				cancel()
			case "extra before read":
				journalOK(t, os.WriteFile(filepath.Join(path, "extra"), nil, 0600))
			case "file mode":
				journalOK(t, os.Chmod(file, 0640))
			case "file owner":
				journalOK(t, os.Chown(file, 1, 0))
			case "file group":
				journalOK(t, os.Chown(file, 0, 1))
			case "hard link":
				journalOK(t, os.Link(file, other))
			case "replaced before read":
				journalOK(t, os.Rename(path, other))
				journalOK(t, os.Mkdir(path, 0700))
				journalOK(t, os.WriteFile(file, raw, 0600))
			}
			refuse(verify(ctx, dir, raw))
			unchanged(raw)
		})
	}
}
