package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// Exercise normal client chain and DNS verification on fresh connections
// across a real key change. Trust only a private root created by this test.
func TestPreviewTrustedRenewal(t *testing.T) {
	e := newPreviewEnv(t)
	issue := func(name string, parent *x509.Certificate, signer ed25519.PrivateKey, ca bool) (*x509.Certificate, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: name},
			NotBefore: e.now.Add(-time.Hour), NotAfter: e.now.Add(30 * day), BasicConstraintsValid: true, IsCA: ca,
			KeyUsage: x509.KeyUsageDigitalSignature}
		if ca {
			template.KeyUsage |= x509.KeyUsageCertSign
		} else {
			template.DNSNames = []string{name}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	root, rootKey := issue("fixture root", nil, nil, true)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	pair := func(root *x509.Certificate, rootKey ed25519.PrivateKey) previewPair {
		t.Helper()
		issuer, signingKey := issue("fixture issuer", root, rootKey, true)
		leaf, key := issue("*.apps.preview.test", issuer, signingKey, false)
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		var chain []byte
		for _, cert := range []*x509.Certificate{leaf, issuer} {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		return previewPair{certPEM: chain, keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), der: leaf.Raw}
	}
	first, second := pair(root, rootKey), pair(root, rootKey)
	e.write(t, first)
	certs := e.certificates(t)
	addr := e.serve(t, certs)
	other, err := e.policy.RouteHost(strings.Repeat("c", 32), strings.Repeat("d", 32), "second")
	if err != nil || other == e.host {
		t.Fatal("second route", err)
	}
	dial := func(host string, pool *x509.CertPool) (tls.ConnectionState, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS13})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer c.Close()
		return c.ConnectionState(), nil
	}
	check := func(want previewPair, pool *x509.CertPool, anchor *x509.Certificate) {
		t.Helper()
		for _, host := range []string{e.host, other} {
			s, err := dial(host, pool)
			if err != nil || s.DidResume || len(s.VerifiedChains) != 1 || len(s.VerifiedChains[0]) != 3 || !bytes.Equal(s.VerifiedChains[0][0].Raw, want.der) || !s.VerifiedChains[0][2].Equal(anchor) {
				t.Fatalf("%s: unexpected verified chain for %s: %v", host, anchor.Subject.CommonName, err)
			}
		}
	}
	check(first, roots, root)
	untrusted := func(pool *x509.CertPool) {
		t.Helper()
		for _, host := range []string{e.host, other} {
			var unknown x509.UnknownAuthorityError
			if _, err := dial(host, pool); !errors.As(err, &unknown) {
				t.Fatalf("%s: expected unknown authority, got %v", host, err)
			}
		}
	}
	untrusted(x509.NewCertPool())
	e.write(t, previewPair{certPEM: second.certPEM, keyPEM: first.keyPEM})
	if changed, err := certs.Reload(); changed || err == nil {
		t.Fatal("mixed pair accepted")
	}
	check(first, roots, root)
	e.write(t, second)
	if changed, err := certs.Reload(); !changed || err != nil {
		t.Fatal("renewal refused", err)
	}
	check(second, roots, root)

	// Distribute the next root before switching chains. Clients with both
	// anchors should continue to verify fresh handshakes throughout.
	next, nextKey := issue("replacement root", nil, nil, true)
	overlap := roots.Clone()
	overlap.AddCert(next)
	replacement := x509.NewCertPool()
	replacement.AddCert(next)
	check(second, overlap, root)
	untrusted(replacement)
	third := pair(next, nextKey)
	e.write(t, third)
	if changed, err := certs.Reload(); !changed || err != nil {
		t.Fatal("root rotation refused", err)
	}
	check(third, overlap, next)
	check(third, replacement, next)
	untrusted(roots)
}
