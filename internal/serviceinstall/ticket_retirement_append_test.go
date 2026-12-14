//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
)

func TestTicketRetirementHistoryAppend(t *testing.T) {
	const prior = 11
	for _, name := range []string{
		"reopen", "lost reply", "head moved", "issuer changed", "replaced during recovery", "wrong root", "remove first", "wrong predecessor", "wrong head", "revoked", "lookup failed",
		"changed prefix", "conflict", "replace directory", "invalid later observation", "extra entry",
		"superseded installation boot", "changed proposal", "published pin", "stale predecessor", "tampered prefix",
		"empty claim", "partial claim", "file sync", "directory sync", "parent sync", "replace after sync", "change earlier record",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			r, s := retirementReview(t)
			root, err := r.retirementRoot(prior)
			must(err)
			base := t.TempDir()
			must(os.Chmod(base, 0700))
			dir := base + "/ticket-retirement"
			must(os.Mkdir(dir, 0700))
			parent, err := os.Open(base)
			must(err)
			defer parent.Close()
			head := root
			latest := func() (string, enrollment.TicketReceipt, error) { return head, r.issuer, nil }
			a, b, c := dir+"/0001.json", dir+"/0002.json", dir+"/0003.json"
			observe := func() retirementObservation {
				return retirementObservation{Previous: head, Boot: s.boot, Invocation: s.invocation, Node: s.node, Fingerprint: s.fingerprint,
					Sequence: s.sequence, InputAbsent: s.inputAbsent, CredentialAbsent: s.credentialAbsent, InstalledSourceAbsent: s.installedSourceAbsent,
					State: s.state, Mount: s.mount, Files: s.files, Issuer: r.issuer}
			}
			read := func(path string) []byte { t.Helper(); raw, err := os.ReadFile(path); must(err); return raw }
			absent := func(path string) {
				t.Helper()
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("unexpected entry", path, err)
				}
			}
			refuse := func(source retirementLatest, next retirementObservation) {
				t.Helper()
				got, err := r.appendRetirementHistory(parent, prior, source, next)
				if got != "" || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("append returned a usable head or wrong error", err)
				}
			}
			advance := func(path string) {
				t.Helper()
				next := observe()
				got, err := r.appendRetirementHistory(parent, prior, latest, next)
				must(err)
				raw, err := json.Marshal(next)
				must(err)
				if got != hash(raw) || !bytes.Equal(read(path), raw) {
					t.Fatal("wrong durable observation")
				}
				if name == "lost reply" {
					resumed, err := r.reconcileRetirementAppend(parent, prior, latest, next)
					must(err)
					if resumed != got {
						t.Fatal("wrong recovered digest")
					}
				}
				// Simulate the independent authority accepting the new pin.
				head = got
			}
			if name == "wrong root" || name == "remove first" {
				if name == "wrong root" {
					head = hash(nil)
				} else {
					s.installedSourceAbsent = true
				}
				refuse(latest, observe())
				absent(a)
				return
			}
			if name == "superseded installation boot" {
				// The first ticketless restart already crossed a boot boundary.
				s.boot, s.state.BootID = hiBootB, hiBootB
			}
			advance(a)
			if _, err := r.readRetirementHistory(parent, prior, latest); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("restart alone accepted", err)
			}
			s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
			s.installedSourceAbsent = true
			advance(b)
			first, second := read(a), read(b)
			s.sequence++
			if name == "superseded installation boot" {
				s.boot, s.state.BootID = hiBootA, hiBootA
				s.invocation = strings.Repeat("3", 32)
			}
			next := observe()
			raw, err := json.Marshal(next)
			must(err)
			switch name {
			case "superseded installation boot", "changed proposal", "published pin", "stale predecessor", "tampered prefix":
				must(os.WriteFile(c, raw, 0600))
				source := latest
				switch name {
				case "changed proposal":
					// Even a callback reusing a slice must not change which
					// independently retained proposal is reconciled.
					next.Files[0], next.Files[1] = next.Files[1], next.Files[0]
					source = func() (string, enrollment.TicketReceipt, error) {
						next.Files[0], next.Files[1] = next.Files[1], next.Files[0]
						return latest()
					}
				case "published pin":
					head = hash(raw)
				case "stale predecessor":
					head = hash(first)
				case "tampered prefix":
					must(os.WriteFile(a, second, 0600))
					first = second
				}
				if got, err := r.reconcileRetirementAppend(parent, prior, source, next); got != "" || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("invalid recovery accepted", err)
				}
				if !bytes.Equal(read(a), first) || !bytes.Equal(read(b), second) || !bytes.Equal(read(c), raw) {
					t.Fatal("recovery changed retained records")
				}
				absent(dir + "/0004.json")
				return
			case "head moved", "issuer changed", "replaced during recovery":
				must(os.WriteFile(c, raw, 0600))
				calls := 0
				source := func() (string, enrollment.TicketReceipt, error) {
					calls++
					fresh := r.issuer
					if calls == 2 {
						switch name {
						case "head moved":
							return hash(raw), fresh, nil
						case "issuer changed":
							fresh.NodeRevoked = true
						case "replaced during recovery":
							must(os.Rename(a, base+"/old"))
							must(os.WriteFile(a, first, 0600))
						}
					}
					return head, fresh, nil
				}
				if got, err := r.reconcileRetirementAppend(parent, prior, source, next); calls != 2 || got != "" || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("unchecked recovery", calls, err)
				}
				return
			case "reopen", "lost reply":
				advance(c)
				reopened, err := os.Open(base)
				must(err)
				defer reopened.Close()
				resumed, err := r.readRetirementHistory(reopened, prior, latest)
				must(err)
				must(resumed.verifyAfterRemoval(s, r.issuer))
				refuse(latest, next)
				absent(dir + "/0004.json")
				if !bytes.Equal(read(a), first) || !bytes.Equal(read(b), second) || !bytes.Equal(read(c), raw) {
					t.Fatal("prefix changed")
				}
				return
			case "wrong predecessor":
				next.Previous = root
			case "wrong head":
				head = root
				next.Previous = root
			case "invalid later observation":
				next.Sequence = prior
			case "extra entry":
				must(os.WriteFile(dir+"/unexpected", raw, 0600))
			case "empty claim", "partial claim":
				payload := raw[:0]
				if name == "partial claim" {
					payload = raw[:len(raw)/2]
				}
				must(os.WriteFile(c, payload, 0600))
				refuse(latest, next)
				if got, err := r.reconcileRetirementAppend(parent, prior, latest, next); got != "" || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("accepted incomplete claim", err)
				}
				if !bytes.Equal(read(c), payload) {
					t.Fatal("interrupted claim changed")
				}
				return
			case "file sync", "directory sync", "parent sync", "replace after sync", "change earlier record":
				prefix, err := scanRetirementPrefix(parent)
				must(err)
				calls := 0
				err = prefix.publishRetirementRow(parent, raw, func(f *os.File) error {
					calls++
					if name == []string{"file sync", "directory sync", "parent sync"}[calls-1] {
						return os.ErrPermission
					}
					must(f.Sync())
					if calls == 3 {
						if name == "replace after sync" {
							must(os.Rename(c, base+"/old"))
							must(os.WriteFile(c, raw, 0600))
						} else {
							must(os.WriteFile(a, second, 0600))
						}
					}
					return nil
				})
				if !errors.Is(err, ErrRecoveryRequired) || !bytes.Equal(read(c), raw) {
					t.Fatal("interrupted publication lost or accepted", err)
				}
				refuse(latest, next)
				if calls < 3 || name == "parent sync" {
					different := next
					different.Sequence++
					if got, err := r.reconcileRetirementAppend(parent, prior, latest, different); got != "" || !errors.Is(err, ErrRecoveryRequired) {
						t.Fatal("different valid proposal accepted", err)
					}
					got, err := r.reconcileRetirementAppend(parent, prior, latest, next)
					must(err)
					if got != hash(raw) {
						t.Fatal("wrong recovered digest")
					}
				}
				absent(dir + "/0004.json")
				return
			}
			source := func() (string, enrollment.TicketReceipt, error) {
				fresh := r.issuer
				switch name {
				case "revoked":
					fresh.NodeRevoked = true
				case "lookup failed":
					return head, fresh, os.ErrPermission
				case "conflict":
					must(os.WriteFile(c, []byte("existing"), 0600))
				case "changed prefix":
					must(os.Rename(a, base+"/old"))
					must(os.WriteFile(a, first, 0600))
				case "replace directory":
					must(os.Rename(dir, base+"/old"))
					must(os.Mkdir(dir, 0700))
					must(os.WriteFile(a, first, 0600))
					must(os.WriteFile(b, second, 0600))
				}
				return head, fresh, nil
			}
			refuse(source, next)
			if name == "conflict" {
				if string(read(c)) != "existing" {
					t.Fatal("existing record overwritten")
				}
			} else {
				absent(c)
			}
			if !bytes.Equal(read(a), first) || !bytes.Equal(read(b), second) {
				t.Fatalf("history changed after %s", name)
			}
		})
	}
}
