package httpapi

import (
	"net/http/httptest"
	"testing"
)

func TestNodePageQueryIsStrict(t *testing.T) {
	for raw, want := range map[string]struct {
		after string
		limit int
	}{
		"limit=1":    {"", 1},
		"limit=1000": {"", 1000},
		"limit=50&after=0123456789abcdef0123456789abcdef": {"0123456789abcdef0123456789abcdef", 50},
		"after=node_1-a&limit=7":                          {"node_1-a", 7},
	} {
		after, limit, ok := nodePageQuery(raw)
		if !ok || after != want.after || limit != want.limit {
			t.Fatalf("nodePageQuery(%q) = %q, %d, %v", raw, after, limit, ok)
		}
	}
	for _, raw := range []string{"", "limit=", "limit=0", "limit=1001", "limit=01", "limit=+1", "limit=-1", "limit=1.5", "limit=1&limit=1", "limit=1&after=", "limit=1&after=a&after=b", "after=a", "limit=1&x=1", "limit=1&after=../x", "limit=1&after=-a", "limit=1;after=a", "limit=1&after=%zz", "limit=1&after=" + string(make([]byte, 300))} {
		if _, _, ok := nodePageQuery(raw); ok {
			t.Fatalf("nodePageQuery(%q) accepted", raw)
		}
	}
}

func TestOnlyNodeInventoryAcceptsQuery(t *testing.T) {
	for _, c := range []struct {
		method, target string
		want           bool
	}{
		{"GET", "/v1/nodes?limit=5", true},
		{"GET", "/v1/nodes?", false},
		{"GET", "/v1/nodes", false},
		{"POST", "/v1/nodes?limit=5", false},
		{"GET", "/v1/nodes/x/maintenance-plan?limit=5", false},
		{"GET", "/v1/projects?limit=5", false},
		{"GET", "/v1/nodes/?limit=5", false},
	} {
		r := httptest.NewRequest(c.method, "https://example.test"+c.target, nil)
		if got := nodeInventoryQuery(r); got != c.want {
			t.Fatalf("nodeInventoryQuery(%s %s) = %v", c.method, c.target, got)
		}
	}
}
