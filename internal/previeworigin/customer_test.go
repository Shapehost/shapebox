package previeworigin

import (
	"errors"
	"strings"
	"testing"
)

func TestCustomerRouteSelection(t *testing.T) {
	const dashboard = "https://example.com"
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	machine := strings.Repeat("c", 32)
	bases := []customerBase{{a, "https://preview.example.net"}, {b, "https://apps.example.org:8443"}}
	reviews := map[string]customerReview{
		a: {bases[0].origin, "example.net", true, true},
		b: {bases[1].origin, "example.org", true, true},
	}
	sites, err := reviewCustomerSites(dashboard, bases, reviews)
	if err != nil {
		t.Fatal(err)
	}
	for i, base := range bases {
		p, err := New(dashboard, base.origin)
		if err != nil {
			t.Fatal(err)
		}
		want, err := p.RouteHost(base.project, machine, "app")
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			want += ":8443"
		}
		origin, err := sites.routeOrigin(base.project, machine, "app")
		if err != nil || origin != "https://"+want {
			t.Fatal(origin, err)
		}
		if err := sites.checkRequest(base.project, machine, "app", want); err != nil {
			t.Fatal(err)
		}
		other := bases[1-i].project
		for _, bad := range [][4]string{
			{other, machine, "app", want},
			{base.project, other, "app", want},
			{base.project, machine, "changed", want},
			{base.project, machine, "app", strings.Split(want, ".")[0] + ".alias.test"},
			{base.project, machine, "app", strings.Split(want, ":")[0] + ":443"},
		} {
			if err := sites.checkRequest(bad[0], bad[1], bad[2], bad[3]); !errors.Is(err, ErrInvalid) {
				t.Fatal("accepted mismatched request", bad)
			}
		}
	}
	for _, bad := range [][3]string{{machine, machine, "app"}, {a, "", "app"}, {b, machine, ""}} {
		if origin, err := sites.routeOrigin(bad[0], bad[1], bad[2]); origin != "" || !errors.Is(err, ErrInvalid) {
			t.Fatal("unexpected fallback", origin, err)
		}
	}
}

func TestCustomerBaseChange(t *testing.T) {
	project, machine := strings.Repeat("a", 32), strings.Repeat("b", 32)
	const dashboard = "https://example.com"
	bases := []customerBase{{project, "https://preview.example.net"}}
	reviews := map[string]customerReview{project: {bases[0].origin, "example.net", true, true}}
	before, err := reviewCustomerSites(dashboard, bases, reviews)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := before.routeOrigin(project, machine, "app")
	if err != nil {
		t.Fatal(err)
	}
	bases[0].origin = "https://other.example.net"
	assertCustomerRefusal(t, bases, reviews)
	reviews[project] = customerReview{bases[0].origin, "example.net", true, true}
	after, err := reviewCustomerSites(dashboard, bases, reviews)
	if err != nil {
		t.Fatal(err)
	}
	authority := strings.TrimPrefix(origin, "https://")
	if err := after.checkRequest(project, machine, "app", authority); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted old authority", err)
	}
}

func TestCustomerReviewRefusals(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	const first = "https://preview.example.net"
	const second = "https://apps.example.org"
	for _, tc := range []struct {
		name, project, origin, site string
	}{
		{"duplicate project", a, second, "example.org"},
		{"invalid project", "B", second, "example.org"},
		{"duplicate base", b, first, "example.net"},
		{"same site", b, "https://other.example.net:8443", "example.net"},
		{"dashboard site", b, "https://apps.example.com", "example.com"},
		{"wrong site review", b, second, "apps.example.org"},
		{"invalid origin", b, second + "/", "example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bases := []customerBase{{a, first}, {tc.project, tc.origin}}
			reviews := map[string]customerReview{
				a: {first, "example.net", true, true},
				b: {tc.origin, tc.site, true, true},
			}
			if tc.project != a && tc.project != b {
				reviews[tc.project] = reviews[b]
				delete(reviews, b)
			}
			assertCustomerRefusal(t, bases, reviews)
		})
	}
	bases := []customerBase{{a, first}}
	assertCustomerRefusal(t, nil, nil)
	assertCustomerRefusal(t, bases, nil)
	for _, review := range []customerReview{
		{first, "example.net", false, true},
		{first, "example.net", true, false},
		{first + ":8443", "example.net", true, true},
	} {
		assertCustomerRefusal(t, bases, map[string]customerReview{a: review})
	}
	assertCustomerRefusal(t, bases, map[string]customerReview{b: {first, "example.net", true, true}})
	// Private suffixes can make a child a different browser site while
	// the parent allocation still controls the child.
	const parent, child = "https://github.io", "https://app.github.io"
	reviews := map[string]customerReview{
		a: {parent, "github.io", true, true},
		b: {child, "app.github.io", true, true},
	}
	assertCustomerRefusal(t, []customerBase{{a, parent}, {b, child}}, reviews)
	assertCustomerRefusal(t, []customerBase{{b, child}, {a, parent}}, reviews)
}

func assertCustomerRefusal(t *testing.T, bases []customerBase, reviews map[string]customerReview) {
	t.Helper()
	sites, err := reviewCustomerSites("https://example.com", bases, reviews)
	if !errors.Is(err, ErrInvalid) || len(sites.byProject) != 0 {
		t.Fatal("expected entire review to fail", err)
	}
}
