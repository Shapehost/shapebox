//go:build linux || darwin

package serviceinstall

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"golang.org/x/sys/unix"
)

func TestTicketRetirementHistoryDirectory(t *testing.T) {
	r, s := retirementReview(t)
	const prior = 11
	root, err := r.retirementRoot(prior)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(prev string) []byte {
		t.Helper()
		raw, err := json.Marshal(retirementObservation{
			Previous: prev, Boot: s.boot, Invocation: s.invocation, Node: s.node, Fingerprint: s.fingerprint,
			Sequence: s.sequence, InputAbsent: s.inputAbsent, CredentialAbsent: s.credentialAbsent,
			InstalledSourceAbsent: s.installedSourceAbsent, State: s.state, Mount: s.mount, Files: s.files, Issuer: r.issuer,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := encode(root)
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	s.installedSourceAbsent = true
	second := encode(hash(first))
	head := hash(second)
	for _, name := range []string{"recover", "nil parent", "nil latest", "lookup failed", "stale pin", "revoked", "loose parent", "loose directory", "loose file", "directory symlink", "record symlink", "hard link", "fifo", "oversize", "empty", "torn", "gap", "missing", "extra", "after read new file", "after read replace file", "after read replace directory", "after read rewrite", "during read replace file"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			base := t.TempDir()
			must(os.Chmod(base, 0700))
			parent, err := os.Open(base)
			must(err)
			defer parent.Close()
			dir := base + "/ticket-retirement"
			a, b := dir+"/0001.json", dir+"/0002.json"
			write := func(path string, data []byte) {
				t.Helper()
				f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				must(err)
				defer f.Close()
				_, err = f.Write(data)
				must(err)
				must(f.Sync())
			}
			create := func() {
				must(os.Mkdir(dir, 0700))
				write(a, first)
				write(b, second)
				d, err := os.Open(dir)
				must(err)
				defer d.Close()
				must(d.Sync())
				must(parent.Sync())
			}
			create()
			called := false
			var latest retirementLatest = func() (string, enrollment.TicketReceipt, error) {
				called = true
				fresh := r.issuer
				switch name {
				case "lookup failed":
					return head, fresh, os.ErrPermission
				case "stale pin":
					return hash(first), fresh, nil
				case "revoked":
					fresh.NodeRevoked = true
				case "after read new file":
					write(dir+"/.tmp", second)
				case "after read replace file":
					must(os.Rename(b, base+"/old"))
					write(b, second)
				case "after read replace directory":
					must(os.Rename(dir, base+"/old"))
					create()
				case "after read rewrite":
					must(os.WriteFile(b, first, 0600))
				}
				return head, fresh, nil
			}
			switch name {
			case "nil parent":
				parent = nil
			case "nil latest":
				latest = nil
			case "loose parent":
				must(os.Chmod(base, 0755))
			case "loose directory":
				must(os.Chmod(dir, 0755))
			case "loose file":
				must(os.Chmod(b, 0644))
			case "directory symlink":
				must(os.Rename(dir, base+"/other"))
				must(os.Symlink(base+"/other", dir))
			case "record symlink":
				must(os.Rename(b, base+"/other"))
				must(os.Symlink(base+"/other", b))
			case "hard link":
				must(os.Link(b, base+"/link"))
			case "fifo":
				must(os.Remove(b))
				must(unix.Mkfifo(b, 0600))
			case "oversize":
				must(os.Truncate(b, maxJSON+1))
			case "empty":
				must(os.Truncate(b, 0))
			case "torn":
				must(os.Truncate(b, int64(len(second)-1)))
			case "gap":
				must(os.Rename(b, dir+"/0003.json"))
			case "missing":
				must(os.Remove(b))
			case "extra":
				write(dir+"/.tmp", second)
			case "during read replace file":
				d, err := os.Open(dir)
				must(err)
				defer d.Close()
				pin, err := retirementOpened(d, true)
				must(err)
				_, err = readRetirementEntry(d, pin.dev, "0002.json", false, func(*os.File, int64) error {
					called = true
					must(os.Rename(b, base+"/old"))
					write(b, second)
					return nil
				})
				if !called || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("missed entry replacement", err)
				}
				return
			}
			got, err := r.readRetirementHistory(parent, prior, latest)
			if name == "recover" {
				must(err)
				must(got.verifyAfterRemoval(s, r.issuer))
				return
			}
			if strings.HasPrefix(name, "after read") && !called {
				t.Fatal("did not reach second scan")
			}
			if !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, ticketlessInstallation{}) {
				t.Fatal("unsafe history returned", err)
			}
		})
	}
}
