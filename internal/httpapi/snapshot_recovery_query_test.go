package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSnapshotRecoveryQuery(t *testing.T) {
	path := "/v1/projects/p/snapshot-recovery"
	page := "?restore_page=1"
	cursor := "&restore_before=" + strings.Repeat("a", 32)
	for _, suffix := range []string{page, page + cursor, "?" + cursor[1:] + "&restore_page=1"} {
		if !snapshotRecoveryQuery(httptest.NewRequest("GET", path+suffix, nil)) {
			t.Fatal(suffix)
		}
	}
	for _, suffix := range []string{"", "?", "?restore_page=0", "?" + cursor[1:], page + "&restore_page=1", page + "&extra=1", page + "&restore_before=", page + cursor + cursor, page + strings.ToUpper(cursor), page + cursor + "a", page + "&restore_before=%zz"} {
		if snapshotRecoveryQuery(httptest.NewRequest("GET", path+suffix, nil)) {
			t.Fatal(suffix)
		}
	}
	for _, req := range []struct{ method, path string }{{"POST", path}, {"GET", path + "/more"}, {"GET", "/v1/projects/p/machines"}} {
		if snapshotRecoveryQuery(httptest.NewRequest(req.method, req.path+page, nil)) {
			t.Fatal(req)
		}
	}
}
