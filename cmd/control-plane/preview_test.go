package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/previeworigin"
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
