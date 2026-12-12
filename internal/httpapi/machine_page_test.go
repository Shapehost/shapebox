package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestMachineInventoryQuery(t *testing.T) {
	for raw, want := range map[string]machines.InventoryQuery{
		"":                               {View: "all", Limit: 1000},
		"view=history&limit=5&after=abc": {View: "history", Limit: 5, After: "abc"},
		"view=active":                    {View: "active", Limit: 1000},
		"id=xyz":                         {View: "all", ID: "xyz", Limit: 1},
	} {
		if got, ok := machinePageQuery(raw); !ok || got != want {
			t.Error(raw, got, ok)
		}
	}
	for _, raw := range []string{"limit=0", "limit=1001", "limit=01", "limit=1&limit=2", "x=y", "after=../x", "view=deleted", "after=", "view=all&view=active", "id=a&after=b", "id=..", "id=%zz"} {
		if _, ok := machinePageQuery(raw); ok {
			t.Error(raw)
		}
	}
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/v1/projects/p/machines?limit=1", true},
		{"POST", "/v1/projects/p/machines?limit=1", false},
		{"GET", "/v1/projects/p/machines?", false},
		{"GET", "/v1/projects/p/machines/foo/start?limit=1", false},
		{"GET", "/v1/projects//machines?limit=1", false},
	} {
		if got := machineInventoryQuery(httptest.NewRequest(tc.method, tc.path, nil)); got != tc.want {
			t.Error(tc)
		}
	}
}
