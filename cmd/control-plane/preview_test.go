package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPreviewTLSRequiresRouteWildcardAndProtectedKey(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmp := t.TempDir()
	p := config.PreviewConfig{BaseOrigin: "https://apps.preview.test", TLSCertFile: filepath.Join(tmp, "cert"), TLSKeyFile: filepath.Join(tmp, "key")}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p.TLSKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := previeworigin.New("https://console.control.test", p.BaseOrigin)
	if e != nil {
		t.Fatal(e)
	}
	write := func(dns string, more ...string) {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns}, DNSNames: append([]string{dns}, more...), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(p.TLSCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); e != nil {
			t.Fatal(e)
		}
	}
	write("console.control.test")
	if _, e = loadPreviewTLS(p, policy, nil); e == nil {
		t.Fatal("dashboardcertaccepted")
	}
	write("probe.apps.preview.test")
	if _, e = loadPreviewTLS(p, policy, nil); e == nil {
		t.Fatal("single probe SAN accepted as route wildcard")
	}
	// SEC-08: a route wildcard that also names the dashboard or its
	// registrable domain is refused.
	for _, extra := range []string{"console.control.test", "*.control.test", "other.control.test"} {
		write("*.apps.preview.test", extra)
		if _, e = loadPreviewTLS(p, policy, nil); e == nil {
			t.Fatal("preview certificate covering the dashboard site accepted", extra)
		}
	}
	write("*.apps.preview.test")
	if _, e = loadPreviewTLS(p, policy, nil); e != nil {
		t.Fatal(e)
	}
	os.Chmod(p.TLSKeyFile, 0644)
	if _, e = loadPreviewTLS(p, policy, nil); e == nil {
		t.Fatal("publickeyfileaccepted")
	}
}

// SEC-08/SEC-72: the preview certificate's key must not be the dashboard's,
// whatever file it was read from.
func TestSEC08PreviewKeyIsNotTheDashboardKey(t *testing.T) {
	certificate := func(key ed25519.PrivateKey, dns string) tls.Certificate {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	_, dashboardKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, previewKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	dashboard := certificate(dashboardKey, "console.control.test")
	if e := previewKeySeparate(certificate(previewKey, "*.apps.preview.test"), dashboard); e != nil {
		t.Fatal("separate preview key refused", e)
	}
	if previewKeySeparate(certificate(dashboardKey, "*.apps.preview.test"), dashboard) == nil {
		t.Fatal("dashboard key accepted for preview")
	}
	if previewKeySeparate(tls.Certificate{}, dashboard) == nil {
		t.Fatal("empty preview certificate accepted")
	}
}
