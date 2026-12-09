package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

// TestSensitiveRoutesMatchAuthzMatrix pins the step-up classification to the
// browser authorization matrix: every platform-administrator mutation, every
// AdminMember action, every delete and password change is sensitive; every
// other browser route (reads, logout, ordinary machine work) is not.
func TestSensitiveRoutesMatchAuthzMatrix(t *testing.T) {
	counts := map[bool]int{}
	for _, r := range authzRoutes {
		path := strings.NewReplacer("{project}", hex32a, "{machine}", hex32a, "{id}", hex32a, "{op}", hex32a, "{user}", hex32a, "{node}", "node-a", "{policy}", hex32a, "{template}", hex32a, "{fingerprint}", hex64a).Replace(r.Path)
		last := path[strings.LastIndexByte(path, '/')+1:]
		want := r.mutation() && (r.Class == authzAdmin || r.AdminMember || r.Method == "DELETE" || last == "delete" || last == "delete-revoke" || last == "checkpoint-delete" || r.Path == "/v1/account/password")
		if got := sensitiveBrowserRoute(r.Method, path); got != want {
			t.Errorf("%s sensitive=%v want %v", r.name(), got, want)
		}
		counts[want]++
	}
	if counts[true] < 40 || counts[false] < 60 {
		t.Fatalf("classification unexpectedly small: %v", counts)
	}
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"POST", "/v1/logout", false},
		{"POST", "/v1/login", false},
		{"GET", "/v1/admin/users", false},
		{"POST", "/v1/admin/users/" + hex32a + "/disable", true},
		{"POST", "/v1/nodes/node-a/revoke", true},
		{"PUT", "/v1/admin/users", false},
		{"POST", "/v1/projects/" + hex32a + "/machines/" + hex32a + "/start", false},
		{"POST", "/v1/projects/" + hex32a + "/machines/" + hex32a + "/delete", true},
	} {
		if sensitiveBrowserRoute(c.method, c.path) != c.want {
			t.Errorf("%s %s sensitive != %v", c.method, c.path, c.want)
		}
	}
}

// Without max_auth_age the gate admits every route without consulting the
// session store (a nil service would panic if it did).
func TestStepUpGateIsNoOpWithoutPolicy(t *testing.T) {
	h := &Handler{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "https://console.test/v1/nodes/node-a/revoke", nil)
	if !h.admitStepUp(w, r, auth.Principal{SessionID: "s"}) || w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("gate acted without policy")
	}
}
