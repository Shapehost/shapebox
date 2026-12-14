package previeworigin

import (
	"strings"
	"testing"
)

func TestSeparateRegistrableOriginsAndCanonicalHosts(t *testing.T) {
	for _, tc := range [][2]string{{"https://app.example.com", "https://preview.example.com"}, {"http://app.control.test", "https://preview.test"}, {"https://control.test/", "https://preview.test"}, {"https://control.test", "https://127.0.0.1"}, {"https://control.test", "https://PREVIEW.test"}, {"https://control.test", "https://preview.test:443"}, {"https://foo.example.co.uk", "https://bar.example.co.uk"}} {
		if _, e := New(tc[0], tc[1]); e == nil {
			t.Fatal(tc)
		}
	}
	p, e := New("https://control.test", "https://preview.test:8443")
	if e != nil {
		t.Fatal(e)
	}
	host, e := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "request")
	if e != nil {
		t.Fatal(e)
	}
	same, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "request")
	if host != same {
		t.Fatal("unstable")
	}
	origin, e := p.OriginForHost(host)
	if e != nil || origin != "https://"+host+":8443" {
		t.Fatal(origin, e)
	}
	for _, h := range []string{host, host + ":443", "evil." + host, host + ".evil", "preview.test:8443"} {
		if _, e := p.RequestHost(h); e == nil {
			t.Fatal(h)
		}
	}
	if got, e := p.RequestHost(host + ":8443"); e != nil || got != host {
		t.Fatal(got, e)
	}
}

func TestRejectNoncanonicalBrowserAuthorities(t *testing.T) {
	// Browsers strip an empty port and interpret numeric endings as IPv4
	// addresses or reject the URL, even if net/url sees a DNS hostname.
	for _, authority := range []string{"example.test:", "127.1", "0177.0.0.1", "0x7f.0x1", "example.123"} {
		raw := "https://" + authority
		if _, err := New(raw, "https://preview.test"); err == nil {
			t.Errorf("accepted dashboard %q", raw)
		}
		if _, err := New("https://control.test", raw); err == nil {
			t.Errorf("accepted preview %q", raw)
		}
	}
}
