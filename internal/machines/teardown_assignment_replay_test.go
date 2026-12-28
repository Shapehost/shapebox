//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAssignmentReplay(t *testing.T) {
	for _, name := range []string{
		"stable", "missing", "nonempty", "reinit", "zero_key", "wrong_key", "zero_nonce",
		"unsafe_parent", "unsafe_marker", "symlink", "hardlink", "alias", "canceled",
		"nested", "callback_error", "late_cancel", "late_parent", "late_record", "late_marker", "full",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			step, cancel := context.WithCancel(ctx)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			read := func(path string) []byte {
				t.Helper()
				raw, err := os.ReadFile(path)
				must(err)
				return raw
			}
			root, err := filepath.EvalSymlinks(t.TempDir())
			must(err)
			dir := filepath.Join(root, "replay")
			must(os.Mkdir(dir, 0700))
			marker := filepath.Join(dir, "witness")
			key, nonce := [32]byte{1}, [32]byte{2}
			digest := sha256.Sum256(nonce[:])
			record := filepath.Join(dir, hex.EncodeToString(digest[:]))
			if name == "nonempty" || name == "zero_key" {
				if name == "nonempty" {
					must(os.WriteFile(record, nonce[:], 0600))
				} else {
					key = [32]byte{}
				}
				if err := initAssignmentReplay(ctx, dir, key); err != ErrConflict {
					t.Fatal("unsafe initialization", err)
				}
				if _, err := os.Lstat(marker); !os.IsNotExist(err) {
					t.Fatal("marker after refused initialization", err)
				}
				return
			}
			must(initAssignmentReplay(ctx, dir, key))
			switch name {
			case "full":
				for i := 0; i < maxAssignmentNonces; i++ {
					must(os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), key[:], 0600))
				}
			case "missing":
				must(os.Remove(marker))
			case "wrong_key":
				key[0]++
			case "zero_nonce":
				nonce = [32]byte{}
			case "unsafe_parent":
				must(os.Chmod(dir, 0755))
			case "unsafe_marker":
				must(os.Chmod(marker, 0644))
			case "symlink":
				must(os.Symlink(filepath.Join(root, "absent"), record))
			case "hardlink":
				must(os.Link(marker, filepath.Join(root, "other")))
			case "alias":
				link := filepath.Join(root, "alias")
				must(os.Symlink(dir, link))
				dir = link
			case "canceled":
				cancel()
			}
			refuseReplay := func() {
				t.Helper()
				if err := withAssignmentNonce(ctx, dir, key, nonce, func() error {
					t.Fatal("repeated challenge reached signer")
					return nil
				}); err != ErrConflict {
					t.Fatal("unexpected replay result", err)
				}
			}
			exchange := func(path string) {
				t.Helper()
				replacement := filepath.Join(root, "new")
				must(os.WriteFile(replacement, read(path), 0600))
				must(os.Rename(replacement, path))
			}
			calls := 0
			err = withAssignmentNonce(step, dir, key, nonce, func() error {
				calls++
				if len(read(record)) == 0 {
					t.Fatal("empty reservation at signing")
				}
				switch name {
				case "nested":
					refuseReplay()
				case "callback_error":
					return ErrConflict
				case "late_cancel":
					cancel()
				case "late_parent":
					witness, used := read(marker), read(record)
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0700))
					must(os.WriteFile(marker, witness, 0600))
					must(os.WriteFile(record, used, 0600))
				case "late_record":
					exchange(record)
				case "late_marker":
					exchange(marker)
				}
				return nil
			})
			switch {
			case name == "stable" || name == "nested" || name == "reinit":
				if err != nil || calls != 1 {
					t.Fatal("missing initial reservation", calls, err)
				}
			case name == "callback_error" || strings.HasPrefix(name, "late_"):
				if err != ErrConflict || calls != 1 {
					t.Fatal("unexpected late refusal", calls, err)
				}
			default:
				if err != ErrConflict || calls != 0 {
					t.Fatal("unsafe reservation", calls, err)
				}
				return
			}
			// Even a failed or canceled signature consumes its nonce. Reopen
			// under a live context and check that refusal preserves the record.
			before := read(record)
			if name == "reinit" {
				if err := initAssignmentReplay(ctx, dir, key); err != ErrConflict {
					t.Fatal("reinitialized used directory", err)
				}
			}
			refuseReplay()
			if !bytes.Equal(before, read(record)) {
				t.Fatal("replaced reservation")
			}
			if name == "stable" {
				fresh := false
				must(withAssignmentNonce(ctx, dir, key, [32]byte{3}, func() error {
					fresh = true
					return nil
				}))
				if !fresh {
					t.Fatal("fresh nonce did not reach signer")
				}
				refuseReplay()
			}
		})
	}
}
