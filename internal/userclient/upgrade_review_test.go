//go:build linux || darwin

package userclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeReview(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	must(err)
	cert := func(raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	local, remote := exchangeTLS(t, "installer.test", upgradegrant.OperatorALPN)
	id := local.Certificates[0]
	keyBytes, err := x509.MarshalPKCS8PrivateKey(id.PrivateKey)
	must(err)
	const origin = "https://control.test"
	for _, name := range []string{"valid", "pin", "origin", "direction", "version", "missing_registration", "extra", "duplicate", "trailing", "bad_ca", "extra_ca", "bad_cert", "bad_peer", "ca_as_leaf", "wrong_key", "key_mode", "key_link", "key_symlink", "extra_key", "unsafe_dir", "dir_link", "review_link", "review_mode", "large_review"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir := privateDir(t)
			f := coordinatorFixture()
			doc := UpgradeReview{Version: 1, Origin: origin, Registration: upgradegrant.CoordinationRegistration{Forward: &f}, Installer: UpgradePeerReview{Address: "127.0.0.1:1234", ServerName: "installer.test", CA: cert(root), Certificate: cert(id.Certificate[0]), PeerSHA256: strings.Repeat("a", 64)}}
			k := keyBytes
			switch name {
			case "origin":
				doc.Origin = "https://other.test"
			case "version":
				doc.Version++
			case "direction":
				doc.Observer = &doc.Installer
			case "missing_registration":
				doc.Registration.Forward = nil
			case "bad_ca":
				doc.Installer.CA = doc.Installer.Certificate
			case "extra_ca":
				doc.Installer.CA += cert(root)
			case "bad_cert":
				doc.Installer.Certificate = "broken"
			case "bad_peer":
				doc.Installer.PeerSHA256 = strings.Repeat("A", 64)
			case "ca_as_leaf":
				doc.Installer.Certificate = cert(root)
			case "wrong_key":
				var e error
				k, e = x509.MarshalPKCS8PrivateKey(remote.Certificates[0].PrivateKey)
				must(e)
			}
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
			if name == "extra_key" {
				keyPEM = append(keyPEM, keyPEM...)
			}
			raw, e := json.Marshal(doc)
			must(e)
			switch name {
			case "extra":
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			case "large_review":
				raw = make([]byte, 256<<10+1)
			}
			digest := sha256.Sum256(raw)
			if name == "pin" {
				digest[0] ^= 1
			}
			reviewPath, keyPath := filepath.Join(dir, "review.json"), filepath.Join(dir, "installer.key")
			must(os.WriteFile(reviewPath, raw, 0600))
			must(os.WriteFile(keyPath, keyPEM, 0600))
			switch name {
			case "key_mode":
				must(os.Chmod(keyPath, 0644))
			case "review_mode":
				must(os.Chmod(reviewPath, 0644))
			case "key_link":
				must(os.Link(keyPath, keyPath+".copy"))
			case "review_link":
				must(os.Link(reviewPath, reviewPath+".copy"))
			case "key_symlink":
				must(os.Rename(keyPath, keyPath+".orig"))
				must(os.Symlink(keyPath+".orig", keyPath))
			case "unsafe_dir":
				must(os.Chmod(dir, 0755))
			case "dir_link":
				link := filepath.Join(privateDir(t), "review")
				must(os.Symlink(dir, link))
				dir = link
			}
			opened, e := upgradeDirectory(dir)
			if name == "dir_link" || name == "unsafe_dir" {
				if e == nil {
					opened.Close()
					t.Fatal("opened unsafe directory")
				}
				return
			}
			must(e)
			defer opened.Close()
			got, cfg, e := loadUpgradeReview(opened, origin, hex.EncodeToString(digest[:]))
			if name == "valid" {
				if e != nil || got.Registration.Node() != f.Node || cfg.Installer.Address != doc.Installer.Address || cfg.Archive != nil {
					t.Fatal("review refused", e)
				}
			} else if e != errCoordinator || got.Version != 0 || cfg.Installer.Identity.PrivateKey != nil {
				t.Fatal("invalid review yielded configuration")
			}
		})
	}
}
