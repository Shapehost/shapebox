//go:build linux || darwin

package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeInventoryPins(t *testing.T) {
	anchor, first, second := hash([]byte("initial")), hash([]byte("first")), hash([]byte("second"))
	for _, name := range []string{
		"reopen", "read_drift", "advance_drift", "compete", "stale", "cycle", "branch", "unsafe_directory", "unsafe_file",
		"symlink", "hardlink", "extra", "malformed", "gap", "wrong_anchor", "foreign_owner",
		"file_sync", "directory_sync", "canceled", "late_cancel", "missing_sync", "bad_hash",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			refuse := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("expected recovery", err)
				}
			}
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			a, b := filepath.Join(root, "0001.pin"), filepath.Join(root, "0002.pin")
			open := func() inventoryPins {
				t.Helper()
				dir, err := os.Open(root)
				must(err)
				t.Cleanup(func() { dir.Close() })
				return inventoryPins{dir: dir, anchor: anchor, syncFile: (*os.File).Sync}
			}
			checkRow := func(path, want string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				must(err)
				info, err := os.Lstat(path)
				must(err)
				if info.Mode() != 0600 || string(raw) != want {
					t.Fatal("unexpected pin bytes or mode", info.Mode())
				}
			}
			p := open()
			current := func(want string) {
				t.Helper()
				got, err := p.current(ctx)
				if want == "" {
					refuse(err)
				} else {
					must(err)
				}
				if got != want {
					t.Fatal("unexpected inventory head", got)
				}
			}
			current(anchor)
			switch name {
			case "reopen":
				must(p.advance(ctx, anchor, first))
				checkRow(a, anchor+first)
				must(p.dir.Close())
				p = open()
				current(first)
				must(p.advance(ctx, first, second))
				must(p.dir.Close())
				p = open()
				current(second)
				checkRow(a, anchor+first)
				checkRow(b, first+second)
				return
			case "compete":
				// Separate directory descriptors share only the stored prefix.
				// Neither the scheduling order nor the winning digest matters.
				start := make(chan struct{})
				type result struct {
					next string
					err  error
				}
				done := make(chan result, 2)
				for _, next := range []string{first, second} {
					other := open()
					go func() {
						<-start
						done <- result{next, other.advance(ctx, anchor, next)}
					}()
				}
				close(start)
				winner, loser := <-done, <-done
				if winner.err != nil {
					winner, loser = loser, winner
				}
				must(winner.err)
				refuse(loser.err)
				checkRow(a, anchor+winner.next)
				current(winner.next)
				return
			case "file_sync", "directory_sync", "late_cancel":
				triggered := false
				p.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					if err != nil {
						return err
					}
					if info.IsDir() == (name == "directory_sync") {
						triggered = true
						if name == "late_cancel" {
							cancel()
						} else {
							return errors.New("injected sync failure")
						}
					}
					return f.Sync()
				}
				refuse(p.advance(ctx, anchor, first))
				if !triggered {
					t.Fatal("missed sync boundary")
				}
				checkRow(a, anchor+first)
				must(p.dir.Close())
				recovered := open()
				got, err := recovered.current(t.Context())
				if err != nil || got != first {
					t.Fatal("failed to recover exact synchronized row", err)
				}
				refuse(recovered.advance(t.Context(), anchor, second))
				return
			case "canceled", "missing_sync", "bad_hash":
				next := first
				switch name {
				case "canceled":
					cancel()
					current("")
				case "missing_sync":
					p.syncFile = nil
				case "bad_hash":
					next = "short"
				}
				refuse(p.advance(ctx, anchor, next))
				entries, err := os.ReadDir(root)
				must(err)
				if len(entries) != 0 {
					t.Fatal("refusal changed the empty inventory")
				}
				return
			}

			must(p.advance(ctx, anchor, first))
			switch name {
			case "read_drift", "advance_drift":
				changed := false
				p.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					must(err)
					if info.IsDir() && !changed {
						changed = true
						must(os.WriteFile(a, []byte(anchor+second), 0600))
					}
					return f.Sync()
				}
				if name == "read_drift" {
					current("")
				} else {
					refuse(p.advance(ctx, first, hash(nil)))
				}
				if !changed {
					t.Fatal("missed directory sync")
				}
				if _, err := os.Lstat(b); !os.IsNotExist(err) {
					t.Fatal("appended after drift")
				}
				return
			case "stale", "cycle":
				if name == "stale" {
					refuse(p.advance(ctx, anchor, second))
				} else {
					refuse(p.advance(ctx, first, anchor))
				}
				current(first)
				checkRow(a, anchor+first)
				return
			case "branch":
				must(os.WriteFile(b, []byte(anchor+second), 0600))
			case "unsafe_directory":
				must(os.Chmod(root, 0755))
			case "unsafe_file":
				must(os.Chmod(a, 0644))
			case "foreign_owner":
				if os.Geteuid() != 0 {
					t.Skip("requires root to change ownership")
				}
				must(os.Chown(a, 1, -1))
			case "symlink", "hardlink":
				outside := filepath.Join(t.TempDir(), "pin")
				if name == "symlink" {
					must(os.Rename(a, outside))
					must(os.Symlink(outside, a))
				} else {
					must(os.Link(a, outside))
				}
			case "extra":
				must(os.WriteFile(filepath.Join(root, "unrelated"), []byte("extra"), 0600))
			case "malformed":
				must(os.WriteFile(a, []byte(anchor+first+"\n"), 0600))
			case "gap":
				must(os.Rename(a, b))
			case "wrong_anchor":
				p.anchor = second
			}
			current("")
			refuse(p.advance(ctx, first, second))
		})
	}
}
