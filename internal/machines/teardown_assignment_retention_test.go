//go:build unix

package machines

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssignmentRetention(t *testing.T) {
	var zero [32]byte
	first, second, other := [32]byte{1}, [32]byte{2}, [32]byte{3}
	for _, name := range []string{
		"before", "after", "missing_predecessor", "missing_successor", "occupied_predecessor",
		"occupied_successor", "unsafe_parent", "unsafe_file", "wrong_predecessor", "equal_pin",
		"zero_bootstrap", "zero_successor", "stale_phase", "symlink", "hardlink", "truncated",
		"canceled", "callback_error", "late_cancel", "late_advance", "late_predecessor",
		"late_successor", "late_parent",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root, err := filepath.EvalSymlinks(t.TempDir())
			must(err)
			dir := filepath.Join(root, "custody")
			must(os.Mkdir(dir, 0700))
			pre := filepath.Join(dir, "predecessor")
			post := filepath.Join(dir, "successor")
			read := func(path string) []byte {
				t.Helper()
				raw, err := os.ReadFile(path)
				must(err)
				return raw
			}
			// A refused write must leave both the old evidence and any
			// unoccupied destination unchanged.
			refuse := func(prior, current [32]byte) {
				t.Helper()
				before, preErr := os.ReadFile(pre)
				after, postErr := os.ReadFile(post)
				if err := retainAssignmentPin(ctx, dir, prior, current); err != ErrConflict {
					t.Fatal("accepted unsafe retention", err)
				}
				check := func(path string, original []byte, err error) {
					t.Helper()
					if os.IsNotExist(err) {
						if _, err := os.Lstat(path); !os.IsNotExist(err) {
							t.Fatal("unexpected pin after refusal", err)
						}
						return
					}
					must(err)
					if !bytes.Equal(read(path), original) {
						t.Fatal("changed retained pin")
					}
				}
				check(pre, before, preErr)
				check(post, after, postErr)
			}
			if name == "zero_bootstrap" {
				refuse(zero, zero)
				return
			}
			must(retainAssignmentPin(ctx, dir, zero, first))
			successor := true
			switch name {
			case "occupied_predecessor":
				refuse(zero, other)
				return
			case "wrong_predecessor":
				refuse(other, second)
				return
			case "equal_pin":
				refuse(first, first)
				return
			case "zero_successor":
				refuse(first, zero)
				return
			case "before", "late_advance":
				successor = false
			case "missing_successor":
				// A request for the successor must never use the predecessor.
			default:
				must(retainAssignmentPin(ctx, dir, first, second))
			}
			switch name {
			case "occupied_successor":
				refuse(first, other)
				return
			case "missing_predecessor":
				must(os.Remove(pre))
			case "unsafe_parent":
				must(os.Chmod(dir, 0755))
			case "unsafe_file":
				must(os.Chmod(pre, 0644))
			case "stale_phase":
				successor = false
			case "symlink":
				must(os.Rename(post, post+".old"))
				must(os.Symlink(post+".old", post))
			case "hardlink":
				must(os.Link(pre, pre+".copy"))
			case "truncated":
				must(os.Truncate(post, 1))
			case "canceled":
				cancel()
			}
			exchange := func(path string) {
				t.Helper()
				must(os.WriteFile(path+".new", read(path), 0600))
				must(os.Rename(path+".new", path))
			}
			calls := 0
			err = withAssignmentPin(ctx, dir, successor, func(pin [32]byte) error {
				calls++
				want := first
				if successor {
					want = second
				}
				if pin != want || calls != 1 || ctx.Err() != nil {
					t.Fatal("unexpected pin or callback")
				}
				switch name {
				case "callback_error":
					return ErrConflict
				case "late_cancel":
					cancel()
				case "late_advance":
					must(retainAssignmentPin(ctx, dir, first, second))
				case "late_predecessor":
					exchange(pre)
				case "late_successor":
					exchange(post)
				case "late_parent":
					a, b := read(pre), read(post)
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0700))
					must(os.WriteFile(pre, a, 0600))
					must(os.WriteFile(post, b, 0600))
				}
				return nil
			})
			if name == "before" || name == "after" {
				if err != nil || calls != 1 {
					t.Fatal("missing retained digest", calls, err)
				}
				return
			}
			want := 0
			if name == "callback_error" || strings.HasPrefix(name, "late_") {
				want = 1
			}
			if err != ErrConflict || calls != want {
				t.Fatal("unsafe pin review", calls, want, err)
			}
		})
	}
}
