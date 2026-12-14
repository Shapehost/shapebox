package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// SNP-06/SNP-13 S1: holder mutations are step-up sensitive, the listing is
// not, and only the listing accepts a query.
func TestPublicationHolderRouteClassification(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/v1/publication-credential-holders", true},
		{"POST", "/v1/publication-credential-holders/revoke", true},
		{"POST", "/v1/publication-credential-holders/rotated", true},
		{"GET", "/v1/publication-credential-holders", false},
	} {
		if sensitiveBrowserRoute(c.method, c.path) != c.want {
			t.Errorf("%s %s sensitive != %v", c.method, c.path, c.want)
		}
	}
	for target, want := range map[string]bool{
		"/v1/publication-credential-holders?node=a":                    true,
		"/v1/publication-credential-holders":                           false,
		"/v1/publication-credential-holders?":                          false,
		"/v1/publication-credential-holders/revoke?node=a":             false,
		"/v1/publication-credential-holders/rotated?rotation_due=true": false,
		"/v1/publication-credential-holders?rotation_due=true":         true,
	} {
		if got := publicationHolderQuery(httptest.NewRequest("GET", target, nil)); got != want {
			t.Errorf("query %s: %v", target, got)
		}
	}
	if publicationHolderQuery(httptest.NewRequest("POST", "/v1/publication-credential-holders?node=a", nil)) {
		t.Error("query on POST")
	}
	for raw, want := range map[string]struct {
		node string
		due  bool
	}{
		"": {}, "node=a": {"a", false}, "node=a%2Fb": {"a/b", false},
		"rotation_due=true": {"", true}, "node=a&rotation_due=true": {"a", true}, "rotation_due=true&node=a": {"a", true},
	} {
		if node, due, after, ok := publicationHolderFilter(raw); !ok || node != want.node || due != want.due || after != "" {
			t.Errorf("filter %q: %q %v %v", raw, node, due, ok)
		}
	}
	long := "node=" + strings.Repeat("a", 129)
	for _, raw := range []string{"node=", "node", "pool=a", "node=a&node=b", "node=a&pool=b", "%zz", long,
		"rotation_due=false", "rotation_due=1", "rotation_due=", "rotation_due", "rotation_due=true&rotation_due=true", "rotation_due=TRUE", "node=a&rotation_due=true&x=1"} {
		if _, _, _, ok := publicationHolderFilter(raw); ok {
			t.Errorf("filter %q accepted", raw)
		}
	}
}

func TestPublicationHolderPageQuery(t *testing.T) {
	cursor := strings.Repeat("0123456789abcdef", 6)
	if node, due, after, ok := publicationHolderFilter("after=" + cursor); !ok || node != "" || due || after != cursor {
		t.Fatalf("cursor alone: %q %v %q %v", node, due, after, ok)
	}
	raw := "after=" + strings.Repeat("%61", 96) + "&rotation_due=true&node=" + strings.Repeat("%62", 128)
	if node, due, after, ok := publicationHolderFilter(raw); !ok || node != strings.Repeat("b", 128) || !due || after != strings.Repeat("a", 96) {
		t.Fatalf("escaped filters: %q %v %q %v", node, due, after, ok)
	}
	for _, query := range []string{
		"after", "after=", "after=" + cursor[:95], "after=" + cursor + "0",
		"after=" + strings.ToUpper(cursor), "after=" + cursor[:95] + "g", "after=" + cursor[:95] + "%zz",
		"after=" + cursor + "&after=" + cursor, "after=" + cursor + "&%61fter=" + cursor,
		"after=" + cursor + "&", "&after=" + cursor, "after=" + cursor + "&&node=a",
		"node=a&after=" + cursor + "&node=b", "after=" + cursor + "&limit=1",
		"after=" + cursor + "&rotation_due=true&rotation_due=true",
	} {
		if _, _, _, ok := publicationHolderFilter(query); ok {
			t.Errorf("accepted %q", query)
		}
	}
}
