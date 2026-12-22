//go:build darwin || linux

package machines

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPairedRecordFile(t *testing.T) {
	expected, inventory, approvals := pairedRecordFixture([]byte("export"))
	raw, pin, err := encodePairedRecord(expected, inventory, approvals)
	if err != nil {
		t.Fatal(err)
	}
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root, "issuer")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "record")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return dir, path
	}
	t.Run("replacement during commitment read", func(t *testing.T) {
		_, path := setup(t)
		record, err := openPairedRecord(t.Context(), path, pin, expected)
		if err != nil {
			t.Fatal(err)
		}
		defer record.close()
		called := false
		got, err := record.checkedCommitment(t.Context(), expected, func(context.Context) ([32]byte, error) {
			called = true
			if err := os.Rename(path, path+".held"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			return pin, nil
		})
		if !called || err != ErrConflict || got != [32]byte{} {
			t.Fatal("released a commitment after a file replacement")
		}
	})
	t.Run("open", func(t *testing.T) {
		dir, path := setup(t)
		refuse := func(ctx context.Context, name string, digest [32]byte) {
			t.Helper()
			file, err := openPairedRecord(ctx, name, digest, expected)
			if file != nil {
				file.close()
			}
			if err == nil || file != nil {
				t.Fatal("opened an invalid record")
			}
		}
		wrong := pin
		wrong[0] ^= 1
		refuse(t.Context(), path, wrong)
		refuse(t.Context(), path, [32]byte{})
		refuse(t.Context(), dir+"/./record", pin)
		refuse(t.Context(), "record", pin)
		refuse(t.Context(), dir, pin)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		refuse(ctx, path, pin)
		other := expected
		other.SecondAdmin = "third"
		if file, err := openPairedRecord(t.Context(), path, pin, other); err == nil || file != nil {
			if file != nil {
				file.close()
			}
			t.Fatal("accepted a different review")
		}
	})

	for _, change := range []string{"content", "truncate", "missing", "file mode", "directory mode", "hard link",
		"file symlink", "directory symlink", "file replacement", "directory replacement", "cancel"} {
		t.Run(change, func(t *testing.T) {
			dir, path := setup(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			file, err := openPairedRecord(ctx, path, pin, expected)
			must(err)
			defer file.close()
			for range 2 {
				got, sigs, err := file.read(ctx)
				must(err)
				if !bytes.Equal(got.Body, inventory.Body) || !bytes.Equal(got.Signature, inventory.Signature) ||
					!bytes.Equal(sigs[0], approvals[0]) || !bytes.Equal(sigs[1], approvals[1]) {
					t.Fatal("record changed on read")
				}
				clear(got.Body)
				clear(sigs[0])
			}

			switch change {
			case "content":
				changed := bytes.Clone(raw)
				changed[len(changed)-1] ^= 1
				must(os.WriteFile(path, changed, 0600))
			case "truncate":
				must(os.Truncate(path, int64(len(raw)-1)))
			case "missing":
				must(os.Remove(path))
			case "file mode":
				must(os.Chmod(path, 0640))
			case "directory mode":
				must(os.Chmod(dir, 0750))
			case "hard link":
				must(os.Link(path, path+".link"))
			case "file symlink":
				must(os.Rename(path, path+".original"))
				must(os.Symlink(path+".original", path))
			case "directory symlink":
				must(os.Rename(dir, dir+".original"))
				must(os.Symlink(dir+".original", dir))
			case "file replacement":
				must(os.Rename(path, path+".original"))
				must(os.WriteFile(path, raw, 0600))
			case "directory replacement":
				// Preserve the original file inode and bytes, replacing only its parent.
				must(os.Rename(dir, dir+".original"))
				must(os.Mkdir(dir, 0700))
				must(os.Rename(filepath.Join(dir+".original", "record"), path))
			case "cancel":
				cancel()
			}
			got, sigs, err := file.read(ctx)
			if err == nil || got.Body != nil || got.Signature != nil || sigs[0] != nil || sigs[1] != nil {
				t.Fatal("returned material after record changed or reader canceled")
			}
			if change == "file replacement" || change == "directory replacement" || change == "cancel" {
				return
			}
			// A new reader must also reject the current invalid state.
			again, err := openPairedRecord(t.Context(), path, pin, expected)
			if again != nil {
				again.close()
			}
			if err == nil || again != nil {
				t.Fatal("accepted invalid record on initial open")
			}
		})
	}
}
