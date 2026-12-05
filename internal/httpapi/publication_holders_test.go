package httpapi

import (
	"net/http/httptest"
	"testing"
)

// SNP-06/SNP-13 S1: holder mutations are step-up sensitive, the listing is
// not, and only the listing accepts a query (the strict node filter).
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
		if node, due, ok := publicationHolderFilter(raw); !ok || node != want.node || due != want.due {
			t.Errorf("filter %q: %q %v %v", raw, node, due, ok)
		}
	}
	long := "node="
	for len(long) <= 256 {
		long += "a"
	}
	for _, raw := range []string{"node=", "node", "pool=a", "node=a&node=b", "node=a&pool=b", "%zz", long,
		"rotation_due=false", "rotation_due=1", "rotation_due=", "rotation_due", "rotation_due=true&rotation_due=true", "rotation_due=TRUE", "node=a&rotation_due=true&x=1"} {
		if _, _, ok := publicationHolderFilter(raw); ok {
			t.Errorf("filter %q accepted", raw)
		}
	}
}
