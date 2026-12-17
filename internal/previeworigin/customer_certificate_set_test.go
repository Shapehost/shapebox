package previeworigin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCustomerCertificateSet(t *testing.T) {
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
	end := start.Add(time.Hour)
	newKey := func() ed25519.PrivateKey {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	var serial int64
	issue := func(key ed25519.PrivateKey, from, to time.Time, names ...string) []byte {
		serial++
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: names, NotBefore: from, NotAfter: to}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	const dash, first, second = "example.com", "*.preview.example.net", "*.apps.example.org"
	dashboardKey, customerKey := newKey(), newKey()
	dashboard := issue(dashboardKey, start, end, dash)
	one := issue(customerKey, start, end, first)
	two := issue(newKey(), start, end, second)
	pair := func(x, y []byte) map[string][]byte { return map[string][]byte{a: x, b: y} }
	valid := pair(one, two)
	t.Run("dashboard SANs", func(t *testing.T) {
		unrelated := issue(dashboardKey, start, end, dash, "www.example.com", "*.unrelated.org", "notexample.net", "example.net.unrelated.org")
		if err := sites.checkCertificateSet(unrelated, valid, start); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{
			"example.net", "preview.example.net", "other.example.net", a + ".preview.example.net",
			first, second, "*.EXAMPLE.NET.", "Other.Example.Org.", "*.net",
		} {
			overlap := issue(dashboardKey, start, end, dash, name)
			if sites.checkCertificateSet(overlap, valid, start) != ErrInvalid {
				t.Errorf("accepted dashboard SAN %q", name)
			}
		}
	})
	t.Run("dashboard SAN under private suffix", func(t *testing.T) {
		const origin = "https://a.github.io"
		private, err := reviewCustomerSites("https://example.com", []customerBase{{a, origin}}, map[string]customerReview{
			a: {origin, "a.github.io", true, true},
		})
		if err != nil {
			t.Fatal(err)
		}
		leaves := map[string][]byte{a: issue(customerKey, start, end, "*.a.github.io")}
		if err := private.checkCertificateSet(dashboard, leaves, start); err != nil {
			t.Fatal(err)
		}
		overlap := issue(dashboardKey, start, end, dash, "b.github.io")
		if private.checkCertificateSet(overlap, leaves, start) != ErrInvalid {
			t.Fatal("accepted sibling under the same registration")
		}
	})
	for _, now := range []time.Time{start, end.Add(-time.Nanosecond)} {
		if err := sites.checkCertificateSet(dashboard, valid, now); err != nil {
			t.Fatal(err)
		}
	}
	renewed := issue(newKey(), start, end, first)
	if err := sites.checkCertificateSet(dashboard, pair(renewed, two), start); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		dashboard []byte
		leaves    map[string][]byte
		now       time.Time
	}{
		"missing dashboard":      {nil, valid, start},
		"wrong dashboard":        {issue(newKey(), start, end, "other.example.com"), valid, start},
		"broken dashboard":       {[]byte{1}, valid, start},
		"missing project":        {dashboard, map[string][]byte{a: one}, start},
		"wrong project":          {dashboard, map[string][]byte{a: one, "extra": two}, start},
		"swapped":                {dashboard, pair(two, one), start},
		"broken leaf":            {dashboard, pair(one, []byte{1}), start},
		"foreign SAN":            {dashboard, pair(issue(newKey(), start, end, first, second), two), start},
		"reissued customer key":  {dashboard, pair(one, issue(customerKey, start, end, second)), start},
		"reissued dashboard key": {dashboard, pair(issue(dashboardKey, start, end, first), two), start},
		"zero time":              {dashboard, valid, time.Time{}},
		"early dashboard":        {issue(newKey(), start.Add(time.Second), end, dash), valid, start},
		"early customer":         {dashboard, pair(issue(newKey(), start.Add(time.Second), end, first), two), start},
		"expired dashboard":      {issue(newKey(), start.Add(-time.Hour), start, dash), valid, start},
		"expired customer":       {dashboard, pair(one, issue(newKey(), start.Add(-time.Hour), start, second)), start},
	} {
		t.Run(name, func(t *testing.T) {
			if sites.checkCertificateSet(tc.dashboard, tc.leaves, tc.now) != ErrInvalid {
				t.Fatal("accepted invalid certificate set")
			}
		})
	}
}
