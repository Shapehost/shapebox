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
		{"GET", "/v1/publication-credential-holders", false},
	} {
		if sensitiveBrowserRoute(c.method, c.path) != c.want {
			t.Errorf("%s %s sensitive != %v", c.method, c.path, c.want)
		}
	}
	for target, want := range map[string]bool{
		"/v1/publication-credential-holders?node=a":        true,
		"/v1/publication-credential-holders":               false,
		"/v1/publication-credential-holders?":              false,
		"/v1/publication-credential-holders/revoke?node=a": false,
	} {
		if got := publicationHolderQuery(httptest.NewRequest("GET", target, nil)); got != want {
			t.Errorf("query %s: %v", target, got)
		}
	}
	if publicationHolderQuery(httptest.NewRequest("POST", "/v1/publication-credential-holders?node=a", nil)) {
		t.Error("query on POST")
	}
	for raw, want := range map[string]string{"": "", "node=a": "a", "node=a%2Fb": "a/b"} {
		if got, ok := publicationHolderNode(raw); !ok || got != want {
			t.Errorf("node %q: %q %v", raw, got, ok)
		}
	}
	long := "node="
	for len(long) <= 256 {
		long += "a"
	}
	for _, raw := range []string{"node=", "node", "pool=a", "node=a&node=b", "node=a&pool=b", "%zz", long} {
		if _, ok := publicationHolderNode(raw); ok {
			t.Errorf("node %q accepted", raw)
		}
	}
}
