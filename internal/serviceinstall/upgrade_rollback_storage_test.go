//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Learn the expected digest from an independent publication. A failed
// writer must never choose the pin for subsequent recovery.
func testRollbackStorage(t *testing.T, original rollbackSnapshotSigner, signed upgradeCurrentReply) {
	t.Helper()
	evidence, err := original.observe(t.Context())
	if err != nil || len(signed.Proofs) != 1 || evidence.historical != signed.Proofs[0] {
		t.Fatal("missing original health observation", err)
	}
	node, plan := original.prior.catalog.NodeID, evidence.baseline.plan
	open := func(t *testing.T, root string) rollbackObservationStore {
		t.Helper()
		d, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return rollbackObservationStore{dir: d, node: node, plan: plan, syncFile: (*os.File).Sync}
	}
	private := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		return root
	}
	t.Run("store_process_exit", func(t *testing.T) {
		observe := coldRollbackObserver(t, t.Context(), node, evidence).load
		got, err := observe(t.Context())
		if err != nil || got != evidence {
			t.Fatal("failed cold reopen", err)
		}
	})
	reference := open(t, private(t))
	pin, err := reference.store(t.Context(), evidence)
	if err != nil || !validHash(pin) {
		t.Fatal("missing independent pin", err)
	}
	for _, name := range []string{
		"reopen", "duplicate", "wrong_node", "wrong_plan", "wrong_digest", "stale_digest", "truncated", "trailing",
		"symlink", "hardlink", "foreign_owner", "unsafe_file", "unsafe_directory", "cancel_read", "cancel_write",
		"dispatch", "generation", "anchor", "journal", "oversized", "receipt", "historical",
		"exit_written", "exit_file_sync", "exit_directory_sync",
		"file_sync", "directory_sync", "late_exchange", "late_write", "late_cancel", "read_sync",
	} {
		t.Run("store_"+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := private(t)
			store := open(t, root)
			path := filepath.Join(root, plan+".health")
			value, digest := evidence, pin
			rejectWrite := func() {
				t.Helper()
				got, err := store.store(ctx, value)
				if got != "" || err != ErrRecoveryRequired {
					t.Fatal("released uncertain pin", err)
				}
			}
			checkRead := func(ok bool) {
				t.Helper()
				got, err := store.load(ctx, digest)
				if ok {
					if err != nil || got != value {
						t.Fatal("lost health observation", err)
					}
				} else if err != ErrRecoveryRequired || got != (rollbackWitnessEvidence{}) {
					t.Fatal("released uncertain observation", err)
				}
			}
			switch name {
			case "dispatch":
				value.dispatch = 0
			case "generation":
				value.generation = hash(nil)
			case "anchor":
				value.baseline.digest = hash(nil)
			case "journal":
				value.journal = "{}\n"
			case "oversized":
				value.journal = strings.Repeat("x", nodeJournalMaxBytes+1)
			case "receipt":
				value.receipt += " "
			case "historical":
				value.historical += " "
			case "cancel_write":
				cancel()
			}
			if value != evidence || ctx.Err() != nil {
				rejectWrite()
				entries, err := os.ReadDir(root)
				must(err)
				if len(entries) != 0 {
					t.Fatal("invalid observation reached storage")
				}
				return
			}
			if name == "stale_digest" {
				value.journal = strings.Replace(value.journal, "62000000", "61000000", 1)
				if value.journal == evidence.journal || value.window.verifyLegacy([]byte(value.journal)) != nil {
					t.Fatal("invalid alternate heartbeat")
				}
			}
			boundary, interrupted := strings.CutPrefix(name, "exit_")
			if interrupted {
				runObservationWriter(t, ctx, root, node, value, boundary)
			} else if name == "file_sync" || name == "directory_sync" {
				triggered := false
				store.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					must(err)
					if info.IsDir() == (name == "directory_sync") {
						triggered = true
						return ErrRecoveryRequired
					}
					return f.Sync()
				}
				rejectWrite()
				if !triggered {
					t.Fatal("missed write sync boundary")
				}
			} else {
				got, err := store.store(ctx, value)
				if err != nil || !validHash(got) || (got == pin) != (name != "stale_digest") {
					t.Fatal("wrong observation digest", err)
				}
			}
			info, err := os.Lstat(path)
			must(err)
			if info.Mode() != 0600 || info.Size() == 0 {
				t.Fatal("unsafe observation file")
			}
			must(store.dir.Close())
			store = open(t, root)
			if interrupted {
				// Process death can leave all bytes visible in the kernel.
				// Recover only against the independently published digest.
				digest = ""
				checkRead(false)
				digest = hash(nil)
				checkRead(false)
				digest = pin
			}
			switch name {
			case "reopen":
				checkRead(true)
				return
			case "duplicate", "file_sync", "directory_sync", "exit_written", "exit_file_sync", "exit_directory_sync":
				checkRead(true)
				rejectWrite()
				after, err := os.Lstat(path)
				must(err)
				if !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
					t.Fatal("replaced existing observation")
				}
				checkRead(true)
				return
			case "wrong_node":
				store.node = strings.Repeat("e", 32)
			case "wrong_plan":
				store.plan = hash(nil)
				must(os.Rename(path, filepath.Join(root, store.plan+".health")))
			case "wrong_digest":
				digest = hash(nil)
			case "truncated":
				must(os.Truncate(path, info.Size()-1))
			case "trailing":
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				must(err)
				_, err = f.WriteString("\n")
				must(err)
				must(f.Close())
			case "symlink", "hardlink":
				outside := filepath.Join(private(t), "copy")
				if name == "symlink" {
					must(os.Rename(path, outside))
					must(os.Symlink(outside, path))
				} else {
					must(os.Link(path, outside))
				}
			case "foreign_owner":
				if os.Geteuid() != 0 {
					t.Skip("requires root to change ownership")
				}
				must(os.Chown(path, 1, -1))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "unsafe_directory":
				must(os.Chmod(root, 0755))
			case "cancel_read":
				cancel()
			case "late_exchange", "late_write", "late_cancel", "read_sync":
				triggered := false
				store.syncFile = func(f *os.File) error {
					fi, err := f.Stat()
					must(err)
					if fi.IsDir() && !triggered {
						triggered = true
						switch name {
						case "late_exchange":
							data, err := os.ReadFile(path)
							must(err)
							must(os.WriteFile(path+".new", data, 0600))
							must(os.Rename(path+".new", path))
						case "late_write":
							must(os.Truncate(path, info.Size()-1))
						case "late_cancel":
							cancel()
						case "read_sync":
							return ErrRecoveryRequired
						}
					}
					return f.Sync()
				}
				checkRead(false)
				if !triggered {
					t.Fatal("missed reopen sync boundary")
				}
				return
			}
			if name == "truncated" || name == "trailing" {
				// Reach the strict decoder even when an external pin matches malformed data.
				raw, err := os.ReadFile(path)
				must(err)
				digest = hash(raw)
			}
			checkRead(false)
		})
	}
}
