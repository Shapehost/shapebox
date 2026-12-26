//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestOperatorConfirmationStore(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	base := upgradegrant.RollbackHeartbeatConfirmation{
		Registration: upgradegrant.RollbackHeartbeatRegistration{
			Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 2,
			Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
			Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("previous")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("authorization"))},
			IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
			Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
		},
		Invocation: strings.Repeat("b", 32), AcceptedAt: now.Add(-30 * time.Second),
	}
	for _, name := range []string{
		"reopen", "duplicate", "node", "plan", "invalid", "offset", "future", "expired", "cancel", "unsafe_directory",
		"file_sync", "directory_sync", "late_cancel", "exchange", "digest", "other_node", "other_plan", "hard_link", "symlink", "unsafe_file",
		"read_sync", "read_cancel", "read_exchange", "truncated", "trailing", "duplicate_field", "version", "oversize", "historical",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			open := func() *os.File {
				dir, err := os.Open(root)
				must(err)
				t.Cleanup(func() { dir.Close() })
				return dir
			}
			s := operatorConfirmationStore{dir: open(), node: base.Registration.Node, plan: base.Registration.Binding.PlanSHA256, syncFile: (*os.File).Sync}
			path := filepath.Join(root, s.plan+".confirmation")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := base
			exchange := func() {
				raw, err := os.ReadFile(path)
				must(err)
				must(os.Rename(path, path+".old"))
				must(os.WriteFile(path, raw, 0600))
			}
			switch name {
			case "node":
				c.Registration.Node = strings.Repeat("d", 32)
			case "plan":
				c.Registration.Binding.PlanSHA256 = hash(nil)
			case "invalid":
				c.Invocation = ""
			case "offset":
				c.AcceptedAt = c.AcceptedAt.In(time.FixedZone("east", 3600))
			case "future":
				c.AcceptedAt = now.Add(time.Minute)
			case "expired":
				c.Registration.Expires = now.Add(-time.Second)
			case "cancel":
				cancel()
			case "unsafe_directory":
				must(os.Chmod(root, 0755))
			case "file_sync", "directory_sync", "exchange", "late_cancel":
				s.syncFile = func(f *os.File) error {
					if name == "file_sync" && f != s.dir || name == "directory_sync" && f == s.dir {
						return ErrRecoveryRequired
					}
					if f == s.dir {
						if name == "exchange" {
							exchange()
						}
						if name == "late_cancel" {
							cancel()
						}
					}
					return f.Sync()
				}
			}
			pin, err := s.store(ctx, c)
			switch name {
			case "node", "plan", "invalid", "offset", "future", "expired", "cancel", "unsafe_directory", "file_sync", "directory_sync", "exchange", "late_cancel":
				if err != ErrRecoveryRequired || pin != "" {
					t.Fatal("released uncertain confirmation pin")
				}
				switch name {
				case "file_sync", "directory_sync", "exchange", "late_cancel":
					s.syncFile = (*os.File).Sync
					if pin, err := s.store(t.Context(), base); err != ErrRecoveryRequired || pin != "" {
						t.Fatal("rewrote reserved name")
					}
				default:
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("invalid confirmation touched directory", err)
					}
				}
				return
			}
			must(err)
			raw, err := os.ReadFile(path)
			must(err)
			if pin != hash(raw) {
				t.Fatal("wrong independent pin")
			}
			s.dir = open()
			switch name {
			case "duplicate":
				next := c
				next.Registration.Sequence++
				if got, err := s.store(ctx, next); err != ErrRecoveryRequired || got != "" {
					t.Fatal("overwrote confirmation")
				}
			case "digest":
				pin = hash(nil)
			case "other_node":
				s.node = strings.Repeat("c", 32)
			case "other_plan":
				s.plan = hash(nil)
				must(os.Rename(path, filepath.Join(root, s.plan+".confirmation")))
			case "hard_link":
				must(os.Link(path, path+".other"))
			case "symlink":
				must(os.Rename(path, path+".other"))
				must(os.Symlink(path+".other", path))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "read_sync", "read_cancel", "read_exchange":
				s.syncFile = func(f *os.File) error {
					if f == s.dir {
						switch name {
						case "read_sync":
							return ErrRecoveryRequired
						case "read_cancel":
							cancel()
						case "read_exchange":
							exchange()
						}
					}
					return f.Sync()
				}
			case "truncated", "trailing", "duplicate_field", "version", "oversize", "historical":
				switch name {
				case "truncated":
					raw = raw[:len(raw)-1]
				case "trailing":
					raw = append(raw, '\n')
				case "duplicate_field":
					raw = bytes.Replace(raw, []byte(`"Version":1`), []byte(`"Version":1,"Version":1`), 1)
				case "version":
					raw = bytes.Replace(raw, []byte(`"Version":1`), []byte(`"Version":2`), 1)
				case "oversize":
					raw = make([]byte, operatorConfirmationLimit+1)
				case "historical":
					c.Registration.Expires = now.Add(-time.Second)
					raw = upgradeJSON(t, storedOperatorConfirmation{Version: 1, Confirmation: c})
				}
				must(os.WriteFile(path, raw, 0600))
				pin = hash(raw)
			}
			got, err := s.load(ctx, pin)
			if name == "reopen" || name == "duplicate" || name == "historical" {
				if err != nil || got != c {
					t.Fatal("lost pinned evidence", err)
				}
			} else if err != ErrRecoveryRequired || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("released uncertain observation")
			}
		})
	}
}

func TestOperatorRetention(t *testing.T) {
	for _, name := range []string{"durable", "uncertain", "missing", "wrong", "changed", "cancel", "no_publish", "no_reader"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := t.TempDir()
			if os.Chmod(root, 0700) != nil {
				t.Fatal("directory mode")
			}
			dir, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			now := time.Now().UTC().Truncate(time.Second)
			c := upgradegrant.RollbackHeartbeatConfirmation{Registration: upgradegrant.RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 3,
				Generation: hash([]byte("now")), SourceGeneration: hash([]byte("source")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("old")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("auth"))},
				IssuerHeadSHA256: hash([]byte("head")), RollbackIntentSHA256: hash([]byte("intent")),
				Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}, Invocation: strings.Repeat("b", 32), AcceptedAt: now}
			var pin string
			reads, writes := 0, 0
			a := OperatorConfirmationArchive{Directory: dir, Node: c.Registration.Node, Plan: c.Registration.Binding.PlanSHA256,
				Publish: func(_ context.Context, digest string) error {
					writes++
					if writes != 1 || !validHash(digest) {
						t.Fatal("repeated or invalid pin")
					}
					pin = digest
					if name == "uncertain" {
						return ErrRecoveryRequired
					}
					return nil
				},
				Current: func(context.Context) (string, error) {
					reads++
					if name == "missing" {
						return "", ErrRecoveryRequired
					}
					if name == "wrong" || name == "changed" && reads > 1 {
						return hash(nil), nil
					}
					if name == "cancel" && reads > 1 {
						cancel()
					}
					return pin, nil
				}}
			if name == "no_publish" {
				a.Publish = nil
			}
			if name == "no_reader" {
				a.Current = nil
			}
			err = a.Retain(ctx, c)
			if name == "durable" {
				if err != nil || reads != 2 || writes != 1 {
					t.Fatal("missing durable observation", err)
				}
				a.Publish = nil
				got, err := a.Load(ctx)
				if err != nil || got != c || reads != 4 {
					t.Fatal("failed independent read")
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("uncertain publication accepted")
			}
			if a.Retain(ctx, c) != ErrRecoveryRequired || writes > 1 {
				t.Fatal("repeated publication")
			}
		})
	}
}
