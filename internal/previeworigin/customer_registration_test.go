package previeworigin

import (
	"errors"
	"strings"
	"testing"
)

func TestRegistrationKey(t *testing.T) {
	for host, want := range map[string]string{
		"preview.example.co.uk": "example.co.uk",
		"github.io":             "github.io",
		"apps.a.github.io":      "github.io",
		"x.y.ck":                "x.y.ck",
		"x.www.ck":              "www.ck",
	} {
		if got, err := registrationKey(host); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", host, got, err, want)
		}
	}
	for _, host := range []string{"co.uk", "y.ck", "app.invalid", "host", "a..com", "example.com:8443", "Example.com"} {
		if got, err := registrationKey(host); err != ErrInvalid || got != "" {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestCustomerRegistration(t *testing.T) {
	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const first, second = "https://a.github.io", "https://b.github.io:8443"
	for _, operator := range []string{"", shared} {
		if key, err := CustomerRegistration(dashboard, operator, second); err != nil || key != "github.io" {
			t.Fatal(key, err)
		}
	}
	for _, tc := range [][3]string{
		{first, "", second},
		{dashboard, first, second},
		{first, second, shared},
		{dashboard, shared, "https://apps.example.net:9443"},
		{dashboard, shared + "/", second},
		{dashboard, shared, "https://apps.example.com"},
		{dashboard, shared, "https://example.org:9443"},
		{dashboard, shared, "https://github.io"},
	} {
		if key, err := CustomerRegistration(tc[0], tc[1], tc[2]); !errors.Is(err, ErrInvalid) || key != "" {
			t.Errorf("accepted %v", tc)
		}
	}

	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	reviews := map[string]customerReview{
		a: {first, "a.github.io", true, true},
		b: {second, "b.github.io", true, true},
	}
	assertCustomerRefusal(t, []customerBase{{a, first}, {b, second}}, reviews)
	assertCustomerRefusal(t, []customerBase{{b, second}, {a, first}}, reviews)
	if sites, err := reviewCustomerSites(first, []customerBase{{b, second}}, map[string]customerReview{b: reviews[b]}); err != ErrInvalid || len(sites.byProject) != 0 {
		t.Fatal("accepted customer under dashboard registration")
	}
}
