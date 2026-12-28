//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestUpgradeInventoryArchive(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node := strings.Repeat("a", 32)
	snapshot := upgradeSnapshot{1, node, hash([]byte("intent")), hash([]byte("install")), hash([]byte("head"))}
	for _, name := range []string{
		"reopen", "bad_length", "empty_frame", "empty", "duplicate", "challenge", "oversized", "aggregate", "too_many", "malformed", "signature",
		"wrong_node", "wrong_key", "wrong_digest", "trailing", "truncated", "unsafe_directory", "unsafe_file",
		"foreign_owner", "symlink", "hardlink", "file_sync", "directory_sync", "late_exchange", "late_write", "canceled",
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
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			open := func() inventoryArchive {
				t.Helper()
				dir, err := os.Open(root)
				must(err)
				t.Cleanup(func() { dir.Close() })
				return inventoryArchive{dir: dir, node: node, witness: pub, syncFile: (*os.File).Sync}
			}
			a := open()
			snap := snapshot
			proofs := []string{strings.Repeat("a", 32<<10), "second\nproof"}
			if name == "empty" {
				snap.HeadSHA256 = snap.InstallReceiptSHA256
				proofs = []string{}
			}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snap)), Proofs: proofs}
			digest := reply.digest()
			path := filepath.Join(root, digest+".snapshot")
			rejectWrite := func() {
				t.Helper()
				got, err := a.store(ctx, reply)
				if !errors.Is(err, ErrRecoveryRequired) || got != "" {
					t.Fatal("returned uncertain digest", err)
				}
			}
			checkRead := func(accept bool) {
				t.Helper()
				got, err := a.load(ctx, digest)
				if accept {
					if err != nil || !reflect.DeepEqual(got, reply) {
						t.Fatal("lost signed snapshot or ordered proofs", err)
					}
				} else if !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, upgradeCurrentReply{}) {
					t.Fatal("returned uncertain snapshot", err)
				}
			}
			switch name {
			case "challenge", "oversized", "aggregate", "too_many", "malformed", "signature", "canceled":
				switch name {
				case "challenge":
					reply.Signature = make([]byte, ed25519.SignatureSize)
				case "oversized":
					reply.Proofs = []string{strings.Repeat("b", (128<<10)+1)}
				case "aggregate":
					block := strings.Repeat("x", 128<<10)
					reply.Proofs = make([]string, 129)
					for i := range reply.Proofs {
						reply.Proofs[i] = block
					}
				case "too_many":
					reply.Proofs = make([]string, 1025)
					for i := range reply.Proofs {
						reply.Proofs[i] = "proof"
					}
				case "malformed":
					reply.Envelope += " "
				case "signature":
					reply.Envelope = string(signUpgradeSnapshot(t, otherKey, snap))
				case "canceled":
					cancel()
				}
				rejectWrite()
				entries, err := os.ReadDir(root)
				must(err)
				if len(entries) != 0 {
					t.Fatal("invalid observation reached archive")
				}
				return
			case "file_sync", "directory_sync":
				triggered := false
				a.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					if err != nil {
						return err
					}
					if info.IsDir() == (name == "directory_sync") {
						triggered = true
						return errors.New("injected sync failure")
					}
					return f.Sync()
				}
				rejectWrite()
				if !triggered {
					t.Fatal("missed sync boundary")
				}
				must(a.dir.Close())
				a = open()
				checkRead(true)
				rejectWrite()
				return
			}

			got, err := a.store(ctx, reply)
			if err != nil || got != digest {
				t.Fatal("failed to archive signed snapshot", err)
			}
			info, err := os.Lstat(path)
			must(err)
			if info.Mode() != 0600 || info.Size() == 0 {
				t.Fatal("unsafe archive entry")
			}
			must(a.dir.Close())
			a = open()
			switch name {
			case "reopen", "empty":
				checkRead(true)
				return
			case "duplicate":
				rejectWrite()
				after, err := os.Lstat(path)
				must(err)
				if !os.SameFile(info, after) {
					t.Fatal("duplicate publication replaced snapshot")
				}
				checkRead(true)
				return
			case "wrong_node":
				a.node = strings.Repeat("b", 32)
			case "wrong_key":
				a.witness = other
			case "wrong_digest":
				digest = hash([]byte("other"))
				must(os.Rename(path, filepath.Join(root, digest+".snapshot")))
			case "bad_length", "empty_frame":
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				must(err)
				var length [4]byte
				if name == "bad_length" {
					length = [4]byte{255, 255, 255, 255}
				}
				_, err = f.WriteAt(length[:], int64(len(inventoryTag)+4+len(reply.Envelope)))
				must(err)
				must(f.Close())
			case "trailing":
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				must(err)
				_, err = f.WriteString("\n")
				must(err)
				must(f.Close())
			case "truncated":
				must(os.Truncate(path, info.Size()-1))
			case "unsafe_directory":
				must(os.Chmod(root, 0755))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "foreign_owner":
				if os.Geteuid() != 0 {
					t.Skip("requires root to change ownership")
				}
				must(os.Chown(path, 1, -1))
			case "symlink", "hardlink":
				outside := filepath.Join(t.TempDir(), "copy")
				if name == "symlink" {
					must(os.Rename(path, outside))
					must(os.Symlink(outside, path))
				} else {
					must(os.Link(path, outside))
				}
			case "late_exchange", "late_write":
				changed := false
				a.syncFile = func(f *os.File) error {
					fi, err := f.Stat()
					must(err)
					if fi.IsDir() && !changed {
						changed = true
						if name == "late_exchange" {
							raw, err := os.ReadFile(path)
							must(err)
							must(os.WriteFile(path+".new", raw, 0600))
							must(os.Rename(path+".new", path))
						} else {
							must(os.Truncate(path, info.Size()-1))
						}
					}
					return f.Sync()
				}
				checkRead(false)
				if !changed {
					t.Fatal("missed directory sync on reopen")
				}
				return
			}
			checkRead(false)
		})
	}
}
