package previeworigin

import (
	"crypto/x509"
	"net"
	"strings"
	"testing"
)

func TestCustomerCertificateNames(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	bases := []customerBase{{a, "https://preview.example.net"}, {b, "https://apps.example.org:8443"}}
	sites, err := reviewCustomerSites("https://example.com", bases, map[string]customerReview{
		a: {bases[0].origin, "example.net", true, true},
		b: {bases[1].origin, "example.org", true, true},
	})
	if err != nil {
		t.Fatal(err)
	}
	host, err := sites.byProject[a].RouteHost(a, strings.Repeat("c", 32), "app")
	if err != nil {
		t.Fatal(err)
	}
	const wildcard = "*.preview.example.net"
	leaf := func(names ...string) *x509.Certificate { return &x509.Certificate{DNSNames: names} }
	first, second := leaf(wildcard, "preview.example.net", host), leaf("*.apps.example.org")
	valid := map[string]*x509.Certificate{a: first, b: second}
	if err := sites.checkCertificateNames(valid); err != nil {
		t.Fatal(err)
	}
	if (customerSites{}).checkCertificateNames(nil) != ErrInvalid {
		t.Fatal("accepted empty review")
	}
	for name, leaves := range map[string]map[string]*x509.Certificate{
		"missing":               {a: first},
		"nil leaf":              {a: first, b: nil},
		"unreviewed":            {a: first, b: second, "extra": first},
		"swapped":               {a: second, b: first},
		"shared":                {a: first, b: first},
		"probe only":            {a: leaf("probe.preview.example.net"), b: second},
		"literal route":         {a: leaf(host), b: second},
		"noncanonical wildcard": {a: leaf("*.PREVIEW.EXAMPLE.NET"), b: second},
		"IP alias":              {a: {DNSNames: []string{wildcard}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}}, b: second},
	} {
		t.Run(name, func(t *testing.T) {
			if sites.checkCertificateNames(leaves) != ErrInvalid {
				t.Fatal("accepted invalid customer certificate set")
			}
		})
	}
	for _, extra := range []string{
		"*.apps.example.org", strings.Repeat("d", 32) + ".apps.example.org",
		"*.example.org", "*.example.net", "other.example.net", "*.nested.preview.example.net",
		"example.com", "dashboard.example.com", "unreviewed.test",
	} {
		if sites.checkCertificateNames(map[string]*x509.Certificate{a: leaf(wildcard, extra), b: second}) != ErrInvalid {
			t.Fatalf("accepted extra SAN %q", extra)
		}
	}
}
