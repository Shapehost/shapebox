package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

type upgradeCatalogRead func([]byte, int64) (int, error)

func (f upgradeCatalogRead) ReadAt(buf []byte, off int64) (int, error) { return f(buf, off) }

func TestUpgradeReleaseCatalog(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := func() ed25519.PrivateKey { _, k, err := ed25519.GenerateKey(nil); check(err); return k }
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	archives, publishers := filepath.Join(root, "archives"), filepath.Join(root, "publishers")
	check(os.Mkdir(publishers, 0700))
	old, newKey, inventory, issuer := key(), key(), key(), key()
	f, catalog := archiveUpgradeWithKey(t, newUpgradeFixture(t), "new", newKey)
	initialUpgradeFixtureWithKey(t, f, catalog, old)
	var index upgradeReleaseIndex
	index.Version = 1
	// Re-sign the existing small archive fixture under the actual release
	// build basenames. Only the manifest and its digest change.
	for digest, a := range catalog {
		read := func(path string) []byte { raw, err := os.ReadFile(path); check(err); return raw }
		var m release.Manifest
		check(json.Unmarshal(read(a.Manifest), &m))
		base := "shapebox-" + m.Version + "-linux-amd64"
		m.Archive.Name = base + ".tar.gz"
		k := newKey
		if digest == f.initial.ManifestSHA256 {
			k = old
		}
		raw, sig, err := release.Sign(m, k)
		check(err)
		id := hash(raw)
		if digest == f.initial.ManifestSHA256 {
			f.initial.ManifestSHA256 = id
		} else {
			f.e.Manifest = m
		}
		index.Entries = append(index.Entries, upgradeReleasePin{id, m.Version, m.KeyID})
		dir := filepath.Join(archives, id)
		check(os.MkdirAll(dir, 0700))
		check(os.WriteFile(filepath.Join(dir, base+".manifest.json"), raw, 0600))
		check(os.WriteFile(filepath.Join(dir, base+".manifest.sig"), sig, 0600))
		check(os.WriteFile(filepath.Join(dir, m.Archive.Name), read(a.Archive), 0600))
		der, err := x509.MarshalPKIXPublicKey(pub(k))
		check(err)
		check(os.WriteFile(filepath.Join(publishers, m.KeyID+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600))
	}
	slices.SortFunc(index.Entries, func(a, b upgradeReleasePin) int { return strings.Compare(a.ManifestSHA256, b.ManifestSHA256) })
	source := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Witness: pub(inventory)}
	receipt := hash([]byte(f.initial.Completion))
	initial := upgradeSnapshot{1, source.NodeID, hash(installIntentBytes(f.e.Installed)), receipt, receipt}
	for _, name := range []string{"valid", "digest", "empty", "oversized", "unterminated", "canceled", "cancel during read", "version", "duplicate", "reverse", "too many", "no initial", "drifted initial", "initial version", "other key", "bad publisher", "wrong version", "misfiled signed release", "publisher substitution", "bad manifest", "bad signature", "bad archive", "symlink archive root", "symlink publisher", "writable key", "relative root", "unclean root", "issuer publisher", "journal publisher", "overlapping witnesses", "injected catalog", "extra field", "duplicate field", "trailing", "traversal"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := source
			s.Witness = bytes.Clone(source.Witness)
			issuerKey := pub(issuer)
			a, p := archives, publishers
			idx := upgradeReleaseIndex{1, slices.Clone(index.Entries)}
			entry := idx.Entries[1]
			publisher := filepath.Join(p, entry.PublisherID+".pem")
			base := filepath.Join(a, entry.ManifestSHA256, "shapebox-"+entry.Version+"-linux-amd64")
			replace := func(path string, symlink bool) {
				t.Helper()
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Remove(path); err != nil {
						t.Error(err)
					}
					if err := os.Rename(path+".saved", path); err != nil {
						t.Error(err)
					}
				})
				if symlink {
					if err := os.Symlink(path+".saved", path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "version":
				idx.Version++
			case "duplicate":
				idx.Entries[1] = idx.Entries[0]
			case "reverse":
				slices.Reverse(idx.Entries)
			case "too many":
				idx.Entries = make([]upgradeReleasePin, maxUpgradeCatalogEntries+1)
			case "no initial":
				idx.Entries = slices.DeleteFunc(idx.Entries, func(e upgradeReleasePin) bool { return e.ManifestSHA256 == s.Initial.ManifestSHA256 })
			case "drifted initial":
				s.Initial.ManifestSHA256 = hash(nil)
			case "initial version":
				s.Initial.Version = "v9.9.9"
			case "other key":
				idx.Entries[1].PublisherID = idx.Entries[0].PublisherID
			case "bad publisher":
				idx.Entries[1].PublisherID = "../key"
			case "wrong version":
				idx.Entries[1].Version = "v1.0.0"
			case "traversal":
				idx.Entries[1].Version = "../v1.0.0"
			case "misfiled signed release":
				// Keep every signed byte and both key pins valid. Only the
				// retained digest and the directory name disagree with the bytes.
				n := 0
				if idx.Entries[n].ManifestSHA256 == s.Initial.ManifestSHA256 {
					n = 1
				}
				src := filepath.Join(a, idx.Entries[n].ManifestSHA256)
				idx.Entries[n].ManifestSHA256 = hash([]byte("other signed release"))
				dst := filepath.Join(a, idx.Entries[n].ManifestSHA256)
				slices.SortFunc(idx.Entries, func(a, b upgradeReleasePin) int { return strings.Compare(a.ManifestSHA256, b.ManifestSHA256) })
				if err := os.Rename(src, dst); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Rename(dst, src); err != nil {
						t.Error(err)
					}
				})
			case "publisher substitution":
				replace(publisher, false)
				other, err := os.ReadFile(filepath.Join(p, idx.Entries[0].PublisherID+".pem"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(publisher, other, 0600); err != nil {
					t.Fatal(err)
				}
			case "bad manifest":
				replace(base+".manifest.json", false)
			case "bad signature":
				replace(base+".manifest.sig", false)
			case "bad archive":
				replace(base+".tar.gz", false)
			case "symlink archive root":
				replace(a, true)
			case "symlink publisher":
				replace(publisher, true)
			case "writable key":
				if err := os.Chmod(publisher, 0666); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Chmod(publisher, 0600); err != nil {
						t.Error(err)
					}
				})
			case "relative root":
				a = "archives"
			case "unclean root":
				a += "/."
			case "issuer publisher":
				issuerKey = pub(old)
			case "journal publisher":
				s.Witness = pub(newKey)
			case "overlapping witnesses":
				issuerKey = s.Witness
			case "injected catalog":
				s.Releases = catalog
			case "canceled":
				cancel()
			}
			raw := upgradeJSON(t, idx)
			switch name {
			case "empty":
				raw = nil
			case "oversized":
				raw = make([]byte, maxUpgradeCatalogBytes+1)
			case "trailing":
				raw = append(raw, '\n')
			case "duplicate field":
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			case "extra field":
				raw = append([]byte(`{"path":"/tmp",`), raw[1:]...)
			}
			pin := hash(raw)
			if name == "digest" {
				pin = hash(nil)
			}
			reader := upgradeCatalogRead(func(buf []byte, off int64) (int, error) {
				if off != 0 || len(buf) != maxUpgradeCatalogBytes+1 || name == "canceled" {
					t.Fatal("unexpected catalog read")
				}
				if name == "cancel during read" {
					cancel()
				}
				if name == "unterminated" {
					return copy(buf, raw), nil
				}
				return bytes.NewReader(raw).ReadAt(buf, off)
			})
			got, err := s.withReleaseCatalog(ctx, reader, pin, a, p, issuerKey)
			if name != "valid" {
				if err != ErrRecoveryRequired || !reflect.DeepEqual(got, upgradeCurrentSource{}) {
					t.Fatal("invalid catalog returned source", err)
				}
				return
			}
			if err != nil || len(got.Releases) != 2 || s.Releases != nil {
				t.Fatal("catalog not loaded", err)
			}
			clear(s.Witness)
			if !bytes.Equal(got.Witness, source.Witness) {
				t.Fatal("borrowed witness")
			}
			if _, err := got.initialPins(ctx, initial); err != nil {
				t.Fatal("initial release", err)
			}
			m, err := release.Canonical(f.e.Manifest)
			if err != nil || !got.Releases[hash(m)].matches(ctx, f.e) {
				t.Fatal("target release", err)
			}
		})
	}
}
