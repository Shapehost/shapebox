package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminInventoryQuery(t *testing.T) {
	id := strings.Repeat("ab", 16)
	query := "?after=" + id
	users := "/v1/admin/users"
	members := "/v1/admin/projects/" + id + "/members"
	for _, path := range []string{users, "/v1/admin/projects", members} {
		if !adminInventoryQuery(httptest.NewRequest("GET", path+query, nil)) {
			t.Errorf("rejected %s", path)
		}
		for _, method := range []string{"POST", "HEAD", "PUT", "DELETE"} {
			if adminInventoryQuery(httptest.NewRequest(method, path+query, nil)) {
				t.Errorf("accepted %s %s", method, path)
			}
		}
	}
	for _, path := range []string{"/v1/projects", users + "/", users + "/" + id + "/disable", members + "/" + id, members + "/" + id + "/remove", "/v1/admin/projects/x/members", strings.Replace(members, id, strings.ToUpper(id), 1), "/v1/admin/%75sers", "/v1/admin%2Fusers"} {
		if adminInventoryQuery(httptest.NewRequest("GET", path+query, nil)) {
			t.Errorf("accepted %s", path)
		}
	}
	for _, q := range []string{"", "?", "?after", "?after=", query[:len(query)-1], query + "a", query + "&", query + "&limit=1", query + "&after=" + id, "?limit=1", "?%61fter=" + id, "?after=%61" + id[1:], "?after=" + strings.ToUpper(id), "?after=g" + id[1:], "?after=+" + id[1:]} {
		if adminInventoryQuery(httptest.NewRequest("GET", users+q, nil)) {
			t.Errorf("accepted %q", q)
		}
	}
}
