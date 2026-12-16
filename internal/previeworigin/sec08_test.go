package previeworigin

import (
	"errors"
	"golang.org/x/net/publicsuffix"
	"strings"
	"testing"
)

// SEC-08: a preview base listed in the private section of the Public Suffix
// List is accepted (each route host is then its own site); an ICANN suffix
// is not, and neither host may sit at or under the other.
func TestSEC08PublicSuffixBaseAndNesting(t *testing.T) {
	if suffix, icann := publicsuffix.PublicSuffix("github.io"); suffix != "github.io" || icann {
		t.Fatal("compiled Public Suffix List no longer lists github.io as a private suffix", suffix, icann)
	}
	p, e := New("https://console.example.com", "https://github.io")
	if e != nil {
		t.Fatal("private public-suffix base refused", e)
	}
	if !p.BaseIsPublicSuffix() {
		t.Fatal("public-suffix base not reported")
	}
	host, e := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "k")
	if e != nil || !strings.HasSuffix(host, ".github.io") || !p.IsRouteHost(host) {
		t.Fatal(host, e)
	}
	if got, e := p.RequestHost(host); e != nil || got != host {
		t.Fatal(got, e)
	}
	// Nesting is by whole labels: a base that merely ends in the dashboard's
	// letters is a different site.
	if _, e := New("https://console.example.com", "https://ample.com"); e != nil {
		t.Fatal("unrelated base with a shared ending refused", e)
	}
	plain, e := New("https://console.control.test", "https://apps.preview.test")
	if e != nil || plain.BaseIsPublicSuffix() || (Policy{}).BaseIsPublicSuffix() {
		t.Fatal("ordinary base reported as public suffix", e)
	}
	for _, tc := range [][2]string{
		{"https://console.github.io", "https://github.io"},          // dashboard under a public-suffix base
		{"https://github.io", "https://console.example.com"},        // dashboard is itself a suffix
		{"https://control.test", "https://co.uk"},                   // ICANN suffix base
		{"https://control.test", "https://com"},                     // single label
		{"https://apps.example.com", "https://preview.example.com"}, // shared registrable domain
	} {
		if _, e := New(tc[0], tc[1]); !errors.Is(e, ErrInvalid) {
			t.Fatal("accepted", tc)
		}
	}
}

// SEC-08: IsRouteHost is exactly one 32-hex label under the base.
func TestSEC08IsRouteHost(t *testing.T) {
	p, e := New("https://control.test", "https://preview.test:8443")
	if e != nil {
		t.Fatal(e)
	}
	host, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "k")
	if !p.IsRouteHost(host) {
		t.Fatal(host)
	}
	label := strings.TrimSuffix(host, ".preview.test")
	for _, name := range []string{"", "preview.test", ".preview.test", "control.test", host + ":8443", host + ".", strings.ToUpper(host), "x." + host, label + "0.preview.test", label[1:] + ".preview.test", label + ".preview.test.evil", label + ".other.test", "127.0.0.1", strings.Repeat("g", 32) + ".preview.test"} {
		if p.IsRouteHost(name) {
			t.Fatal("accepted", name)
		}
	}
	if (Policy{}).IsRouteHost(host) {
		t.Fatal("empty policy accepted a route host")
	}
}

// SEC-08: the preview certificate must not reach the dashboard's site.
func TestSEC08CertificateNamesStayOutOfDashboardSite(t *testing.T) {
	p, e := New("https://console.control.test", "https://apps.preview.test")
	if e != nil {
		t.Fatal(e)
	}
	never := func(string) error { return errors.New("no") }
	if e := p.CheckCertificateNames([]string{"*.apps.preview.test"}, never); e != nil {
		t.Fatal("route wildcard refused", e)
	}
	if e := p.CheckCertificateNames([]string{"*.apps.preview.test", "apps.preview.test", "unrelated.example.org"}, never); e != nil {
		t.Fatal("unrelated names refused", e)
	}
	for _, names := range [][]string{
		{"*.apps.preview.test", "console.control.test"},
		{"*.apps.preview.test", "CONSOLE.control.test."},
		{"*.apps.preview.test", "OTHER.CONTROL.TEST"},
		{"*.control.test"},
		{"other.control.test"},
		{"control.test"},
		{"*.test"},
	} {
		if p.CheckCertificateNames(names, never) == nil {
			t.Fatal("accepted", names)
		}
	}
	if p.CheckCertificateNames([]string{"*.apps.preview.test"}, func(string) error { return nil }) == nil {
		t.Fatal("certificate verifying for the dashboard accepted")
	}
	if (Policy{}).CheckCertificateNames([]string{"*.apps.preview.test"}, never) == nil {
		t.Fatal("empty policy accepted")
	}
	// A preview base on the Public Suffix List may share a parent with the
	// dashboard; its own wildcard is still outside the dashboard's site.
	for _, base := range []string{"s3.amazonaws.com", "us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com"} {
		parent := base[strings.Index(base, ".")+1:]
		if suffix, icann := publicsuffix.PublicSuffix(base); suffix != base || icann {
			continue
		}
		if suffix, _ := publicsuffix.PublicSuffix(parent); suffix == parent {
			continue
		}
		if _, e := publicsuffix.EffectiveTLDPlusOne("console." + parent); e != nil {
			continue
		}
		q, e := New("https://console."+parent, "https://"+base)
		if e != nil {
			t.Fatal("public-suffix base beside the dashboard refused", base, e)
		}
		if e := q.CheckCertificateNames([]string{"*." + base}, never); e != nil {
			t.Fatal("public-suffix wildcard refused", base, e)
		}
		if q.CheckCertificateNames([]string{"*." + base, "other." + parent}, never) == nil {
			t.Fatal("dashboard sibling accepted", base)
		}
		// A public-suffix base under the dashboard host itself is its own
		// site, so only the nesting rule refuses it.
		if _, e := New("https://"+parent, "https://"+base); !errors.Is(e, ErrInvalid) {
			t.Fatal("public-suffix base under the dashboard host accepted", base)
		}
		return
	}
	t.Fatal("no multi-label private public suffix found in the compiled list")
}

// SEC-08: whatever the host or server name, IsRouteHost and RequestHost
// accept only the exact lowercase "<32 hex>.<base>" form (with the configured
// port for RequestHost), and the certificate check never panics.
func FuzzSEC08RouteHostNormalization(f *testing.F) {
	p, e := New("https://console.control.test", "https://apps.preview.test:8443")
	if e != nil {
		f.Fatal(e)
	}
	host, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "k")
	for _, s := range []string{host, host + ":8443", strings.ToUpper(host), host + ".", host + ".:8443", "x." + host, "[::1]:8443", "apps.preview.test", "xn--" + host, host + ":08443", host + "\x00", " " + host, host + ":8443:8443"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		suffix := ".apps.preview.test"
		if p.IsRouteHost(name) {
			label := strings.TrimSuffix(name, suffix)
			if len(name) != 32+len(suffix) || !strings.HasSuffix(name, suffix) || strings.Trim(label, "0123456789abcdef") != "" {
				t.Fatalf("IsRouteHost accepted %q", name)
			}
		}
		if got, e := p.RequestHost(name); e == nil {
			if name != got+":8443" || !p.IsRouteHost(got) {
				t.Fatalf("RequestHost(%q) = %q", name, got)
			}
		}
		_ = p.CheckCertificateNames([]string{name}, nil)
	})
}

// A product can keep its existing apex origin while a single test customer
// supplies the preview base. A DNS alias cannot select a different base.
func TestSEC08ProductOriginAndCustomerBase(t *testing.T) {
	const product = "https://example.com"
	p, err := New(product, "https://preview.example.net")
	if err != nil {
		t.Fatal(err)
	}
	project, machine := strings.Repeat("a", 32), strings.Repeat("b", 32)
	host, err := p.RouteHost(project, machine, "app")
	if err != nil || !strings.HasSuffix(host, ".preview.example.net") || p.DashboardOrigin() != product {
		t.Fatal(host, err)
	}
	if got, err := p.RequestHost(host); err != nil || got != host {
		t.Fatal(got, err)
	}
	other, err := New(product, "https://preview.example.org")
	if err != nil {
		t.Fatal(err)
	}
	alias, err := other.RouteHost(project, machine, "app")
	if err != nil {
		t.Fatal(err)
	}
	for _, unbound := range []string{alias, "app.preview.example.net", "example.com"} {
		if _, err := p.RequestHost(unbound); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unexpected authority %q: %v", unbound, err)
		}
	}
	if _, err := other.OriginForHost(host); !errors.Is(err, ErrInvalid) {
		t.Fatal("previous route survived a base change", err)
	}
}
