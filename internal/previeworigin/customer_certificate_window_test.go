package previeworigin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCustomerCertificateWindow(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	bases := []customerBase{{a, "https://preview.example.net"}, {b, "https://apps.example.org:8443"}}
	sites, err := reviewCustomerSites("https://example.com:9443", bases, map[string]customerReview{
		a: {bases[0].origin, "example.net", true, true},
		b: {bases[1].origin, "example.org", true, true},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mid, end := start.Add(2*time.Hour), start.Add(4*time.Hour)
	key := func() ed25519.PrivateKey {
		t.Helper()
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	var serial int64
	issue := func(name string, subject ed25519.PrivateKey, issuer *x509.Certificate, signer ed25519.PrivateKey, from, to time.Time, usage x509.ExtKeyUsage) *x509.Certificate {
		t.Helper()
		serial++
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: to, BasicConstraintsValid: true}
		if usage == x509.ExtKeyUsageAny {
			cert.IsCA = true
			cert.KeyUsage = x509.KeyUsageCertSign
		} else {
			cert.KeyUsage = x509.KeyUsageDigitalSignature
			cert.DNSNames = []string{name}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		}
		if issuer == nil {
			issuer = cert
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, issuer, subject.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	rootKey, intermediateKey := key(), key()
	root := issue("Root", rootKey, nil, rootKey, start, end, x509.ExtKeyUsageAny)
	ca := issue("Issuer", intermediateKey, root, rootKey, start, end, x509.ExtKeyUsageAny)
	pool := func(certs ...*x509.Certificate) *x509.CertPool {
		p := x509.NewCertPool()
		for _, c := range certs {
			p.AddCert(c)
		}
		return p
	}
	leaf := func(name string, k ed25519.PrivateKey, to time.Time, usage x509.ExtKeyUsage) [][]byte {
		t.Helper()
		return [][]byte{issue(name, k, ca, intermediateKey, start, to, usage).Raw, ca.Raw}
	}
	const server = x509.ExtKeyUsageServerAuth
	const first, second = "*.preview.example.net", "*.apps.example.org"
	firstKey := key()
	withUsage := func(name string, usage x509.KeyUsage) [][]byte {
		t.Helper()
		k := key()
		template := issue(name, k, ca, intermediateKey, start, end, server)
		template.KeyUsage = usage
		der, err := x509.CreateCertificate(rand.Reader, template, ca, k.Public(), intermediateKey)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{der, ca.Raw}
	}
	dash := leaf("example.com", key(), end, server)
	one, two := leaf(first, firstKey, end, server), leaf(second, key(), end, server)
	projects := func(x, y [][]byte) map[string][][]byte { return map[string][][]byte{a: x, b: y} }
	valid := projects(one, two)
	roots := pool(root)
	for _, chain := range [][][]byte{one, {one[0], ca.Raw, root.Raw}} {
		if err := sites.checkCertificateWindow(dash, projects(chain, two), roots, roots, start, end); err != nil {
			t.Fatal("rejected exact validity interval", err)
		}
	}
	if err := sites.checkCertificateWindow(dash, projects(withUsage(first, 0), two), roots, roots, start, end); err != nil {
		t.Fatal("rejected leaf with omitted key usage", err)
	}
	// Reissue with the same subjects and keys so the signatures still match.
	// Two roots may cover opposite ends without either covering the full window.
	early := issue("Root", rootKey, nil, rootKey, start, mid, x509.ExtKeyUsageAny)
	late := issue("Root", rootKey, nil, rootKey, mid, end, x509.ExtKeyUsageAny)
	shortCA := issue("Issuer", intermediateKey, root, rootKey, start, mid, x509.ExtKeyUsageAny)
	foreignKey := key()
	foreign := issue("Root", foreignKey, nil, foreignKey, start, end, x509.ExtKeyUsageAny)
	separate := [][]byte{issue("example.com", key(), foreign, foreignKey, start, end, server).Raw}
	dashboardRoots := pool(foreign)
	if err := sites.checkCertificateWindow(separate, projects(one, two), dashboardRoots, roots, start, end); err != nil {
		t.Fatal("independent dashboard chain refused", err)
	}
	reused := [][]byte{issue("example.com", firstKey, foreign, foreignKey, start, end, server).Raw}
	shortRoot := issue("Root", foreignKey, nil, foreignKey, start, mid, x509.ExtKeyUsageAny)
	if sites.checkCertificateWindow(reused, projects(one, two), dashboardRoots, roots, start, end) != ErrInvalid ||
		sites.checkCertificateWindow(separate, projects(one, two), pool(shortRoot), roots, start, end) != ErrInvalid ||
		sites.checkCertificateWindow(separate, projects(one, two), roots, dashboardRoots, start, end) != ErrInvalid ||
		sites.checkCertificateWindow(dash, projects(one, two), dashboardRoots, roots, start, end) != ErrInvalid ||
		sites.checkCertificateWindow(separate, projects(one, two), dashboardRoots, dashboardRoots, start, end) != ErrInvalid ||
		sites.checkCertificateWindow(separate, projects(one, two), nil, roots, start, end) != ErrInvalid {
		t.Fatal("accepted a chain without its own reviewed anchor")
	}
	for name, tc := range map[string]struct {
		dashboard [][]byte
		projects  map[string][][]byte
		roots     *x509.CertPool
		from, to  time.Time
	}{
		"empty dashboard":      {nil, valid, roots, start, end},
		"zero end":             {dash, valid, roots, start, time.Time{}},
		"empty window":         {dash, valid, roots, start, start},
		"reversed window":      {dash, valid, roots, end, start},
		"before issue":         {dash, valid, roots, start.Add(-time.Nanosecond), end},
		"after expiry":         {dash, valid, roots, start, end.Add(time.Nanosecond)},
		"implicit trust":       {dash, valid, nil, start, end},
		"unknown root":         {dash, valid, pool(foreign), start, end},
		"root expires":         {dash, valid, pool(early), start, end},
		"split trust":          {dash, valid, pool(early, late), start, end},
		"intermediate expires": {dash, projects([][]byte{one[0], shortCA.Raw}, two), roots, start, end},
		"dashboard expires":    {leaf("example.com", key(), mid, server), valid, roots, start, end},
		"customer expires":     {dash, projects(leaf(first, firstKey, mid, server), two), roots, start, end},
		"wrong dashboard":      {leaf("other.example.com", key(), end, server), valid, roots, start, end},
		"wrong customer":       {dash, projects(two, one), roots, start, end},
		"customer cannot sign": {dash, projects(withUsage(first, x509.KeyUsageKeyEncipherment), two), roots, start, end},
		"dashboard no signing": {withUsage("example.com", x509.KeyUsageKeyEncipherment), valid, roots, start, end},
		"client only":          {dash, projects(leaf(first, firstKey, end, x509.ExtKeyUsageClientAuth), two), roots, start, end},
		"reused key":           {dash, projects(one, leaf(second, firstKey, end, server)), roots, start, end},
		"missing issuer":       {dash, projects(one[:1], two), roots, start, end},
		"unused certificate":   {dash, projects([][]byte{one[0], ca.Raw, foreign.Raw}, two), roots, start, end},
		"reordered chain":      {dash, projects([][]byte{one[0], root.Raw, ca.Raw}, two), roots, start, end},
		"duplicate issuer":     {dash, projects([][]byte{one[0], ca.Raw, ca.Raw}, two), roots, start, end},
		"malformed issuer":     {dash, projects([][]byte{one[0], {1}}, two), roots, start, end},
		"missing chain":        {dash, projects(nil, two), roots, start, end},
	} {
		t.Run(name, func(t *testing.T) {
			if err := sites.checkCertificateWindow(tc.dashboard, tc.projects, tc.roots, tc.roots, tc.from, tc.to); err != ErrInvalid {
				t.Fatal("expected invalid window", err)
			}
		})
	}
}
