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
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeConfirmationReview(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	must(err)
	ca, err = x509.ParseCertificate(root)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	certificate := func(raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	var serial int64 = 1
	issue := func(host string, usage x509.ExtKeyUsage) ([]byte, []byte) {
		t.Helper()
		serial++
		public, private, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, key)
		must(err)
		der, err := x509.MarshalPKCS8PrivateKey(private)
		must(err)
		return raw, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	keys := make(map[string][]byte)
	peer := func(role string) UpgradePeerReview {
		t.Helper()
		host := role + ".test"
		local, private := issue("operator.test", x509.ExtKeyUsageClientAuth)
		remote, other := issue(host, x509.ExtKeyUsageServerAuth)
		// The witness initiates the confirmation connection. Here the
		// operator holds the server key and pins the witness client.
		if role == "confirmation" {
			local, remote, private, host = remote, local, other, ""
		}
		keys[role] = private
		pin := sha256.Sum256(remote)
		return UpgradePeerReview{
			Address: "127.0.0.1:" + strconv.Itoa(12000+len(keys)), ServerName: host,
			CA: certificate(root), Certificate: certificate(local), PeerSHA256: hex.EncodeToString(pin[:]),
		}
	}
	installer, observer, custodian := peer("installer"), peer("observer"), peer("custodian")
	listener, reader := peer("confirmation"), peer("confirmation-custody")
	const origin = "https://control.test"
	f := coordinatorFixture()
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: f.Node, Certificate: f.Certificate, Expires: f.Expires, Sequence: f.Sequence, Generation: f.Generation, SourceGeneration: f.SourceGeneration,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: f.Pending.Plan, AuthorizationSHA256: f.Pending.Authorization},
		IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: f.Intent, RollbackIntent: f.Intent.Add(time.Second),
	}
	for _, name := range []string{"valid", "wrong_digest", "listener_mode", "custody_mode", "listener_key", "custody_key",
		"missing_listener", "missing_custody", "missing_pair", "v1_fields", "wrong_direction", "server_name",
		"hostname", "wildcard", "multicast", "zero_port", "noncanonical_port", "occupied"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir := privateDir(t)
			must(os.Mkdir(filepath.Join(dir, "archive"), 0700))
			for role, data := range keys {
				must(os.WriteFile(filepath.Join(dir, role+".key"), data, 0600))
			}
			local := listener
			doc := UpgradeReview{
				Version: 2, Origin: origin, Registration: upgradegrant.CoordinationRegistration{Rollback: &r},
				Installer: installer, Observer: &observer, Custodian: &custodian, Confirmation: &local, ConfirmationCustody: &reader,
			}
			reserved, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			must(err)
			defer reserved.Close()
			local.Address = reserved.Addr().String()
			_, port, err := net.SplitHostPort(local.Address)
			must(err)
			switch name {
			case "listener_mode":
				must(os.Chmod(filepath.Join(dir, "confirmation.key"), 0644))
			case "custody_mode":
				must(os.Chmod(filepath.Join(dir, "confirmation-custody.key"), 0644))
			case "listener_key":
				must(os.WriteFile(filepath.Join(dir, "confirmation.key"), keys["observer"], 0600))
			case "custody_key":
				must(os.WriteFile(filepath.Join(dir, "confirmation-custody.key"), keys["custodian"], 0600))
			case "missing_listener":
				doc.Confirmation = nil
			case "missing_custody":
				doc.ConfirmationCustody = nil
			case "missing_pair":
				doc.Confirmation, doc.ConfirmationCustody = nil, nil
			case "v1_fields":
				doc.Version = 1
			case "wrong_direction":
				doc.Registration = upgradegrant.CoordinationRegistration{Forward: &f}
				doc.Observer, doc.Custodian = nil, nil
			case "server_name":
				local.ServerName = "confirmation.test"
			case "hostname":
				local.Address = "localhost:" + port
			case "wildcard":
				local.Address = "0.0.0.0:" + port
			case "multicast":
				local.Address = "224.0.0.1:" + port
			case "zero_port":
				local.Address = "127.0.0.1:0"
			case "noncanonical_port":
				local.Address = "127.0.0.1:0" + port
			}
			raw, err := json.Marshal(doc)
			must(err)
			must(os.WriteFile(filepath.Join(dir, "review.json"), raw, 0600))
			digest := sha256.Sum256(raw)
			if name == "wrong_digest" {
				digest[0] ^= 1
			}
			opened, err := upgradeDirectory(dir)
			must(err)
			defer opened.Close()
			if name != "occupied" {
				must(reserved.Close())
			}
			got, cfg, err := loadUpgradeReview(opened, origin, hex.EncodeToString(digest[:]))
			if cfg.Archive != nil {
				defer cfg.Archive.Close()
			}
			if cfg.Confirmation != nil && cfg.Confirmation.Listener != nil {
				defer cfg.Confirmation.Listener.Close()
			}
			if name != "valid" {
				if err != errCoordinator || !reflect.ValueOf(got).IsZero() || !reflect.ValueOf(cfg).IsZero() {
					t.Fatal("invalid review returned configuration", err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, doc) || cfg.Archive == nil || cfg.Confirmation == nil || cfg.Confirmation.Listener == nil {
				t.Fatal("failed to load rollback review", err)
			}
			if info, err := cfg.Archive.Stat(); err != nil || !info.IsDir() || cfg.Archive.Name() != filepath.Join(dir, "archive") {
				t.Fatal("missing confirmation archive", err)
			}
			l, c := cfg.Confirmation, cfg.ConfirmationCustody
			if l.Listener.Addr().String() != local.Address || c.Address != reader.Address || c.ServerName != reader.ServerName ||
				hex.EncodeToString(l.Peer[:]) != local.PeerSHA256 || hex.EncodeToString(c.Peer[:]) != reader.PeerSHA256 ||
				l.Roots == nil || c.Roots == nil || !l.Roots.Equal(roots) || !c.Roots.Equal(roots) ||
				len(l.Identity.Certificate) != 1 || len(c.Identity.Certificate) != 1 ||
				certificate(l.Identity.Certificate[0]) != local.Certificate ||
				certificate(c.Identity.Certificate[0]) != reader.Certificate {
				t.Fatal("changed confirmation endpoint or credentials")
			}
			pins := map[[32]byte]bool{r.Certificate: true}
			must(c.Prepare(pins))
			_, err = l.PrepareConfirmation(pins)
			must(err)
		})
	}
}
