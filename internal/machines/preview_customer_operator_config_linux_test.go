package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
	"golang.org/x/sys/unix"
)

func writeCustomerOperatorJSON(t *testing.T, path string, v any) [32]byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(raw)
}

func customerOperatorFixture(t *testing.T, peerUID uint32) (string, [32]byte, customerOperatorConfig, customerPreviewRecord) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	scope := previeworigin.CustomerScope{Installation: [32]byte{1}, Project: strings.Repeat("a", 32), Binding: strings.Repeat("b", 32),
		Origin: "https://apps.example.org", Generation: 4}
	a := customerPreviewAssignment{Installation: scope.Installation, Revision: [32]byte{2}, Project: scope.Project, Generation: 4,
		Dashboard: "https://example.com", Shared: "https://shared.example.net", Origin: scope.Origin, Registration: "example.org", Expires: time.Now().UTC().Add(time.Hour)}
	record := customerPreviewRecord{Version: 1, Assignment: a, BindingID: scope.Binding, Receipt: [32]byte{3}}
	cfg := customerOperatorConfig{Version: 1, Scope: scope, Dashboard: a.Dashboard, Shared: a.Shared,
		AssignmentFile: filepath.Join(dir, "assignment"), SeedFile: filepath.Join(dir, "seed"),
		PublicKey: [32]byte(pub), PeerUID: peerUID, Expires: a.Expires.Unix() - 10, InvalidThrough: 3}
	cfg.AssignmentSHA256 = writeCustomerOperatorJSON(t, cfg.AssignmentFile, record)
	if err := os.WriteFile(cfg.SeedFile, key[:ed25519.SeedSize], 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "review")
	return path, writeCustomerOperatorJSON(t, path, cfg), cfg, record
}

func customerOperatorTestPeer() uint32 {
	if os.Geteuid() == 1042 {
		return 1043
	}
	return 1042
}

func TestCustomerOperatorConfig(t *testing.T) {
	path, pin, c, r := customerOperatorFixture(t, customerOperatorTestPeer())
	other, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	lock := func(mode int) error { return unix.Flock(int(other.Fd()), mode|unix.LOCK_NB) }
	if err := lock(unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if got, err := loadCustomerOperator(t.Context(), path, pin, 3); err != ErrConflict || got != nil {
		t.Fatal("loaded during exclusive update", err)
	}
	if err := lock(unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f, err := loadCustomerOperator(t.Context(), path, pin, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	if !f.intact() || !f.review.current() || f.review.set.assignment != r.Assignment || f.review.set.binding.BindingID != r.BindingID ||
		f.receipt != r.Receipt || f.floor != c.InvalidThrough || f.expires != c.Expires || f.peerUID != c.PeerUID ||
		!bytes.Equal(f.key.Public().(ed25519.PublicKey), c.PublicKey[:]) {
		t.Fatal("operator inputs changed")
	}
	if err := lock(unix.LOCK_SH); err != nil {
		t.Fatal("reader excluded", err)
	}
	if err := lock(unix.LOCK_EX); err != unix.EWOULDBLOCK {
		t.Fatal("missing shared custody", err)
	}
	key := f.key
	f.close()
	if !bytes.Equal(key, make([]byte, ed25519.PrivateKeySize)) || f.intact() {
		t.Fatal("key or descriptors retained")
	}
	if err := lock(unix.LOCK_EX); err != nil {
		t.Fatal("review lock retained", err)
	}
}

func TestCustomerOperatorConfigRefusals(t *testing.T) {
	for _, name := range []string{"version", "zero pin", "wrong pin", "duplicate", "trailing", "root peer", "invalid peer", "same peer",
		"expired", "beyond assignment", "old floor", "negative minimum", "negative floor", "withdrawn",
		"scope", "receipt", "assignment pin", "wrong public key", "wrong seed", "short seed", "same input",
		"directory mode", "review mode", "assignment mode", "seed mode", "link", "hardlink", "ancestor link", "cancel"} {
		t.Run(name, func(t *testing.T) {
			path, pin, c, r := customerOperatorFixture(t, customerOperatorTestPeer())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			minimum := int64(3)
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "version":
				c.Version++
			case "root peer":
				c.PeerUID = 0
			case "same peer":
				c.PeerUID = uint32(os.Geteuid())
			case "invalid peer":
				c.PeerUID = ^uint32(0)
			case "expired":
				c.Expires = time.Now().Unix()
			case "beyond assignment":
				c.Expires = r.Assignment.Expires.Unix() + 1
			case "old floor":
				c.InvalidThrough--
			case "negative minimum":
				minimum = -1
			case "negative floor":
				c.InvalidThrough = -1
			case "withdrawn":
				c.InvalidThrough++
			case "scope":
				c.Scope.Project = strings.Repeat("c", 32)
			case "receipt":
				r.Receipt = [32]byte{}
				c.AssignmentSHA256 = writeCustomerOperatorJSON(t, c.AssignmentFile, r)
			case "assignment pin":
				c.AssignmentSHA256[0]++
			case "wrong public key":
				c.PublicKey[0]++
			case "wrong seed":
				check(os.WriteFile(c.SeedFile, bytes.Repeat([]byte{7}, 32), 0600))
			case "short seed":
				check(os.Truncate(c.SeedFile, 31))
			case "same input":
				c.SeedFile = c.AssignmentFile
			case "directory mode":
				check(os.Chmod(filepath.Dir(path), 0755))
			case "assignment mode":
				check(os.Chmod(c.AssignmentFile, 0644))
			case "seed mode":
				check(os.Chmod(c.SeedFile, 0644))
			case "link":
				check(os.Symlink(c.SeedFile, c.SeedFile+".link"))
				c.SeedFile += ".link"
			case "hardlink":
				check(os.Link(c.SeedFile, c.SeedFile+".other"))
			case "ancestor link":
				dir := filepath.Dir(path)
				alias := filepath.Join(dir, "alias")
				check(os.Symlink(filepath.Dir(dir), alias))
				c.SeedFile = filepath.Join(alias, filepath.Base(dir), "seed")
			case "cancel":
				cancel()
			}
			pin = writeCustomerOperatorJSON(t, path, c)
			switch name {
			case "zero pin":
				pin = [32]byte{}
			case "wrong pin":
				pin[0]++
			case "review mode":
				check(os.Chmod(path, 0644))
			case "duplicate", "trailing":
				raw, err := os.ReadFile(path)
				check(err)
				if name == "duplicate" {
					raw = append([]byte(`{"Version":1,`), raw[1:]...)
				} else {
					raw = append(raw, '\n')
				}
				check(os.WriteFile(path, raw, 0600))
				pin = sha256.Sum256(raw)
			}
			if got, err := loadCustomerOperator(ctx, path, pin, minimum); err != ErrConflict || got != nil {
				t.Fatal("invalid review accepted", err)
			}
			other, err := os.Open(path)
			check(err)
			defer other.Close()
			check(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		})
	}
}

func TestCustomerOperatorConfigDrift(t *testing.T) {
	for _, name := range []string{"review", "assignment", "seed"} {
		t.Run(name+"_ancestor", func(t *testing.T) {
			path, _, c, _ := customerOperatorFixture(t, customerOperatorTestPeer())
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ancestor := filepath.Join(root, "inputs")
			private := filepath.Join(ancestor, "private")
			if err := os.MkdirAll(private, 0700); err != nil {
				t.Fatal(err)
			}
			target := map[string]*string{"review": &path, "assignment": &c.AssignmentFile, "seed": &c.SeedFile}[name]
			moved := filepath.Join(private, name)
			if err := os.Rename(*target, moved); err != nil {
				t.Fatal(err)
			}
			*target = moved
			pin := writeCustomerOperatorJSON(t, path, c)
			f, err := loadCustomerOperator(t.Context(), path, pin, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			if err := os.Rename(ancestor, ancestor+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(ancestor+".original", ancestor); err != nil {
				t.Fatal(err)
			}
			if !f.config.intact() || !f.assignment.intact() || !f.seed.intact() {
				t.Fatal("fixture changed a pinned parent or file")
			}
			if f.intact() {
				t.Fatal("new symlink in an ancestor went unnoticed")
			}
		})
		t.Run(name, func(t *testing.T) {
			path, pin, c, _ := customerOperatorFixture(t, customerOperatorTestPeer())
			f, err := loadCustomerOperator(t.Context(), path, pin, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			target := map[string]string{"review": path, "assignment": c.AssignmentFile, "seed": c.SeedFile}[name]
			if err := os.Chmod(target, 0400); err != nil {
				t.Fatal(err)
			}
			if f.intact() {
				t.Fatal("input drift unnoticed")
			}
		})
	}
}
