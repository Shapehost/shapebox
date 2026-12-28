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

func TestOperatorPinStore(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := upgradegrant.RollbackHeartbeatConfirmation{Registration: upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 2,
		Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("prior")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("grant"))},
		IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
		Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
	}, Invocation: strings.Repeat("b", 32), AcceptedAt: now.Add(-time.Second)}
	for _, name := range []string{
		"cold", "duplicate", "missing", "invalid_digest", "invalid_node", "invalid_plan", "unsafe_directory", "canceled",
		"file_sync", "directory_sync", "late_cancel", "publish_exchange", "contended_publish", "contended_read",
		"wrong_node", "wrong_plan", "wrong_digest", "unsafe_file", "hard_link", "symlink", "read_exchange", "read_sync", "read_cancel",
		"version", "duplicate_field", "truncated", "trailing", "oversize",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			open := func(path string) *os.File {
				t.Helper()
				dir, err := os.Open(path)
				must(err)
				t.Cleanup(func() { dir.Close() })
				return dir
			}
			root, pins := t.TempDir(), t.TempDir()
			must(os.Chmod(root, 0700))
			must(os.Chmod(pins, 0700))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := operatorPinStore{dir: open(pins), node: c.Registration.Node, plan: c.Registration.Binding.PlanSHA256, syncFile: (*os.File).Sync}
			path := filepath.Join(pins, s.plan+".pin")
			a := OperatorConfirmationArchive{Directory: open(root), Node: s.node, Plan: s.plan}
			refuseRead := func(store operatorPinStore) {
				t.Helper()
				if got, err := store.current(ctx); err != ErrRecoveryRequired || got != "" {
					t.Fatal("released uncertain pin", err)
				}
			}
			contents := func() []byte { t.Helper(); b, err := os.ReadFile(path); must(err); return b }
			exchange := func() {
				raw := contents()
				must(os.Rename(path, path+".old"))
				must(os.WriteFile(path, raw, 0600))
			}
			switch name {
			case "missing":
				refuseRead(s)
				return
			case "invalid_digest", "invalid_node", "invalid_plan", "unsafe_directory", "canceled":
				digest := hash(nil)
				switch name {
				case "invalid_digest":
					digest = "invalid"
				case "invalid_node":
					s.node = ""
				case "invalid_plan":
					s.plan = "../plan"
				case "unsafe_directory":
					must(os.Chmod(pins, 0755))
				case "canceled":
					cancel()
				}
				if err := s.publish(ctx, digest); err != ErrRecoveryRequired {
					t.Fatal("accepted invalid publication", err)
				}
				entries, err := os.ReadDir(pins)
				must(err)
				if len(entries) != 0 {
					t.Fatal("invalid publication reserved a name")
				}
				return
			}
			// Enter the second operation while the first still holds its lock.
			// Use an independently opened directory and a different plan so that
			// exclusive creation of the first file cannot mask a missing lock.
			contended := false
			compete := func() {
				contended = true
				other := s
				other.dir = open(pins)
				other.syncFile = (*os.File).Sync
				refuseRead(other)
				other.plan = hash([]byte("another plan"))
				if err := other.publish(ctx, hash(nil)); err != ErrRecoveryRequired {
					t.Fatal("concurrent publication", err)
				}
			}
			s.syncFile = func(f *os.File) error {
				info, err := f.Stat()
				if err != nil {
					return err
				}
				if info.IsDir() {
					switch name {
					case "directory_sync":
						return ErrRecoveryRequired
					case "late_cancel":
						cancel()
					case "publish_exchange":
						exchange()
					}
				} else {
					switch name {
					case "file_sync":
						return ErrRecoveryRequired
					case "contended_publish":
						if !contended {
							compete()
						}
					}
				}
				return f.Sync()
			}
			a.Publish, a.Current = s.publish, s.current
			err := a.Retain(ctx, c)
			switch name {
			case "file_sync", "directory_sync", "late_cancel", "publish_exchange":
				if err != ErrRecoveryRequired {
					t.Fatal("uncertain archive accepted", err)
				}
				raw := contents()
				s.syncFile = (*os.File).Sync
				if err := s.publish(t.Context(), hash(nil)); err != ErrRecoveryRequired || !bytes.Equal(raw, contents()) {
					t.Fatal("replaced uncertain pin", err)
				}
				return
			}
			must(err)
			must(s.dir.Close())
			must(a.Directory.Close())
			s.dir = open(pins)
			a.Directory = open(root)
			s.syncFile = (*os.File).Sync
			a.Publish = nil
			raw, err := os.ReadFile(filepath.Join(root, s.plan+".confirmation"))
			must(err)
			digest := hash(raw)
			pin, err := s.current(ctx)
			must(err)
			if pin != digest {
				t.Fatal("pin does not cover the confirmation bytes")
			}
			body := contents()
			switch name {
			case "duplicate":
				for _, other := range []string{digest, hash(nil)} {
					if err := s.publish(ctx, other); err != ErrRecoveryRequired || !bytes.Equal(body, contents()) {
						t.Fatal("pin overwritten", err)
					}
				}
			case "wrong_node":
				s.node = strings.Repeat("d", 32)
			case "wrong_plan":
				s.plan = hash(nil)
				must(os.Rename(path, filepath.Join(pins, s.plan+".pin")))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "hard_link":
				must(os.Link(path, path+".other"))
			case "symlink":
				must(os.Rename(path, path+".other"))
				must(os.Symlink(path+".other", path))
			case "contended_read", "read_exchange", "read_sync", "read_cancel":
				s.syncFile = func(f *os.File) error {
					info, err := f.Stat()
					if err != nil {
						return err
					}
					if !info.IsDir() {
						switch name {
						case "contended_read":
							if !contended {
								compete()
							}
						case "read_exchange":
							exchange()
						case "read_sync":
							return ErrRecoveryRequired
						case "read_cancel":
							cancel()
						}
					}
					return f.Sync()
				}
			case "version", "duplicate_field", "truncated", "trailing", "oversize", "wrong_digest":
				switch name {
				case "version":
					body = bytes.Replace(body, []byte(`"Version":1`), []byte(`"Version":2`), 1)
				case "duplicate_field":
					body = bytes.Replace(body, []byte(`"Version":1`), []byte(`"Version":1,"Version":1`), 1)
				case "truncated":
					body = body[:len(body)-1]
				case "trailing":
					body = append(body, '\n')
				case "oversize":
					body = make([]byte, 257)
				case "wrong_digest":
					body = bytes.Replace(body, []byte(digest), []byte(hash(nil)), 1)
				}
				must(os.WriteFile(path, body, 0600))
			}
			a.Current = s.current
			got, err := a.Load(ctx)
			switch name {
			case "cold", "duplicate", "contended_publish", "contended_read":
				if err != nil || got != c {
					t.Fatal("confirmation lost after cold reopen", err)
				}
				if strings.HasPrefix(name, "contended_") && !contended {
					t.Fatal("missed lock check")
				}
			default:
				if err != ErrRecoveryRequired || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("released unverified confirmation", err)
				}
			}
		})
	}
}
