//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Each link has its own in-memory authority and independently pinned peers.
func newUpgradeLink(t *testing.T, ctx context.Context, host string) (userclient.UpgradeEndpoint, serviceinstall.UpgradeListener, []byte) {
	t.Helper()
	now := time.Now()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Exchange test authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	remote := issue(2, host, x509.ExtKeyUsageServerAuth)
	operator := issue(3, "operator.test", x509.ExtKeyUsageClientAuth)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if until, ok := ctx.Deadline(); ok {
		if err := listener.SetDeadline(until); err != nil {
			t.Fatal(err)
		}
	}
	return userclient.UpgradeEndpoint{
		Address: listener.Addr().String(), ServerName: host, Roots: pool,
		Identity: operator, Peer: sha256.Sum256(remote.Certificate[0]),
	}, serviceinstall.UpgradeListener{
		Listener: listener, Identity: remote, Roots: pool.Clone(),
		Peer: sha256.Sum256(operator.Certificate[0]),
	}, ca.Raw
}
