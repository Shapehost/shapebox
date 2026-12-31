//go:build integration

package httpapi

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProvisioningHTTPNormalLifecycleAndGuards(t *testing.T) {
	db, ctx := httpDatabase(t)
	s := auth.NewService(db)
	token, _ := auth.GenerateToken()
	if e := s.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	admin, e := s.RedeemBootstrap(ctx, token, "admin@example.test", "administrator test password", "Initial")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := New(s, config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.test", DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"})
	if e != nil {
		t.Fatal(e)
	}
	h := raw.(*Handler)
	call := func(method, path string, body any, login auth.LoginResult, csrf, origin string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://console.example.test"+path, bytes.NewReader(b))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: h.cookie, Value: login.SessionToken})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	origin := "https://console.example.test"
	body := map[string]any{"key": strings.Repeat("1", 32), "spec": map[string]string{"email": "ordinary@example.test"}, "password": "ordinary test password"}
	for _, v := range []struct{ csrf, origin string }{{"", origin}, {admin.CSRFToken, "https://foreign.test"}} {
		if w := call("POST", "/v1/admin/users", body, admin, v.csrf, v.origin); w.Code != 403 {
			t.Fatal("guard", w.Code)
		}
	}
	bad := map[string]any{"key": strings.Repeat("1", 32), "spec": map[string]any{"email": "ordinary@example.test", "platform_admin": true}, "password": "ordinary test password"}
	if w := call("POST", "/v1/admin/users", bad, admin, admin.CSRFToken, origin); w.Code != 400 {
		t.Fatal("admin injection", w.Code)
	}
	w := call("POST", "/v1/admin/users", body, admin, admin.CSRFToken, origin)
	if w.Code != 200 {
		t.Fatal("create", w.Code, w.Body.String())
	}
	var user auth.ProvisionReceipt
	if e = json.Unmarshal(w.Body.Bytes(), &user); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(w.Body.String(), "password") {
		t.Fatal("password response")
	}
	if w = call("POST", "/v1/admin/users", body, admin, admin.CSRFToken, origin); w.Code != 409 {
		t.Fatal("one shot", w.Code)
	}
	ordinary, e := s.Login(ctx, "ordinary@example.test", "ordinary test password")
	if e != nil {
		t.Fatal(e)
	}
	if w = call("GET", "/v1/admin/users", nil, ordinary, "", origin); w.Code != 401 {
		t.Fatal("nonadmin inventory", w.Code)
	}
	pbody := map[string]any{"key": strings.Repeat("2", 32), "spec": map[string]string{"name": "Ordinary project", "owner_id": user.UserID}}
	w = call("POST", "/v1/admin/projects", pbody, admin, admin.CSRFToken, origin)
	if w.Code != 200 {
		t.Fatal("project", w.Code, w.Body.String())
	}
	var project auth.ProvisionReceipt
	json.Unmarshal(w.Body.Bytes(), &project)
	w = call("GET", "/v1/projects", nil, ordinary, "", origin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), project.ProjectID) || strings.Contains(w.Body.String(), "Initial") {
		t.Fatal("project isolation", w.Code, w.Body.String())
	}
	path := "/v1/admin/projects/" + project.ProjectID + "/members/" + user.UserID
	if w = call("POST", path, map[string]any{"key": strings.Repeat("3", 32), "spec": map[string]string{"role": "viewer"}}, admin, admin.CSRFToken, origin); w.Code != 409 {
		t.Fatal("last owner", w.Code)
	}
	if w = call("GET", "/v1/admin/projects/"+project.ProjectID+"/members", nil, admin, "", origin); w.Code != 200 || !strings.Contains(w.Body.String(), user.UserID) {
		t.Fatal("members inventory", w.Code)
	}
	cursor := "?after=" + strings.Repeat("f", 32)
	for _, route := range []string{"/v1/admin/users", "/v1/admin/projects", "/v1/admin/projects/" + project.ProjectID + "/members"} {
		w = call("GET", route+cursor, nil, admin, "", origin)
		var fields map[string]json.RawMessage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 2 || string(fields["entries"]) != "[]" || string(fields["truncated"]) != "false" {
			t.Fatalf("past last on %s: %d %s", route, w.Code, w.Body.String())
		}
		if w = call("GET", route+cursor, nil, ordinary, "", origin); w.Code != 401 {
			t.Fatal("nonadmin page", route, w.Code)
		}
	}
	if w = call("GET", "/v1/admin/users"+cursor, nil, admin, "", "https://foreign.test"); w.Code != 403 {
		t.Fatal("foreign origin page", w.Code)
	}
	for _, req := range []struct{ method, path string }{
		{"GET", "/v1/admin/users" + cursor + "&after=" + user.UserID},
		{"GET", "/v1/admin/projects?after="},
		{"GET", path + cursor},
		{"POST", "/v1/admin/projects" + cursor},
	} {
		if w = call(req.method, req.path, nil, admin, admin.CSRFToken, origin); w.Code != 400 || !strings.Contains(w.Body.String(), "query_not_supported") {
			t.Fatal("invalid query", req, w.Code)
		}
	}
	member := "/v1/admin/projects/" + project.ProjectID + "/members/" + admin.User.ID
	post := func(suffix, body string, status int) string {
		t.Helper()
		w := call("POST", member+suffix, json.RawMessage(body), admin, admin.CSRFToken, origin)
		if w.Code != status {
			t.Fatalf("membership %s %s: got %d %s, want %d", suffix, body, w.Code, w.Body.String(), status)
		}
		return w.Body.String()
	}
	// Original CLI always sends password, even for an unconditional grant.
	post("", `{"key":"44444444444444444444444444444444","password":"","spec":{"role":"viewer"}}`, 200)
	const prefix = `{"key":"55555555555555555555555555555555"`
	for _, extra := range []string{
		``, `,"spec":null`, `,"Spec":{}`, `,"spec":{"role":""}`,
		`,"spec":{"expected_role":"admin"},"spec":{}`,
		`,"spec":{"expected_role":"invalid","expected_role":"viewer"}`,
		`,"spec":{"expected_role":"owner","Expected_Role":"viewer"}`,
		`,"spec":{"expected_\u0072ole":"viewer"}`,
		`,"key":"66666666666666666666666666666666","spec":{}`,
		`,"password":"x","password":"","spec":{}`,
	} {
		post("/remove", prefix+extra+"}", 400)
	}
	post("", prefix+`,"spec":{"role":"admin","role":"operator"}}`, 400)
	post("/remove", prefix+`,"spec":{"expected_role":"admin"}}`, 409)
	// The lookup would remove a viewer if it accidentally submitted the
	// missing operation. The conditional promotion below must still succeed.
	lookup := prefix + `,"action":"member.remove","spec":{"expected_role":"viewer"}}`
	post("/receipt", lookup, 404)
	for _, extra := range []string{
		`,"action":"project.create","spec":{}`,
		`,"action":"member.remove","action":"member.set","spec":{"role":"admin"}`,
		`,"action":"member.remove","password":"","spec":{}`,
		`,"action":"member.remove","spec":{"expected_role":"viewer","expected_role":"operator"}`,
		`,"action":"member.remove","spec":{"user_id":"x"}`,
		`,"action":"member.remove"`,
	} {
		post("/receipt", prefix+extra+"}", 400)
	}
	if w = call("POST", member+"/receipt", json.RawMessage(lookup), ordinary, ordinary.CSRFToken, origin); w.Code != 401 {
		t.Fatal("ordinary account receipt", w.Code)
	}
	if w = call("POST", member+"/receipt", json.RawMessage(lookup), admin, "", origin); w.Code != 403 {
		t.Fatal("receipt CSRF", w.Code)
	}
	// The failed requests left both the viewer role and the key available.
	grant := prefix + `,"spec":{"role":"operator","expected_role":"viewer"}}`
	receipt := post("", grant, 200)
	removed := post("/remove", prefix+`,"spec":{},"password":""}`, 200)
	post("/receipt", lookup, 404) // Same key, different precondition.
	readSet := prefix + `,"action":"member.set","spec":{"role":"operator","expected_role":"viewer"}}`
	readRemove := prefix + `,"action":"member.remove","spec":{}}`
	if post("/receipt", readSet, 200) != receipt || post("/receipt", readRemove, 200) != removed {
		t.Fatal("wrong receipt for shared key and distinct actions")
	}
	if post("", grant, 200) != receipt {
		t.Fatal("historical membership receipt changed")
	}
	post("", `{"key":"66666666666666666666666666666666","spec":{"role":"operator","expected_role":"absent"}}`, 200)
	if post("/receipt", readRemove, 200) != removed {
		t.Fatal("removal receipt changed after restoration")
	}
	post("", `{"key":"77777777777777777777777777777777","spec":{"role":"viewer","expected_role":"operator"}}`, 200)
	if e = s.Logout(ctx, admin.SessionToken); e != nil {
		t.Fatal(e)
	}
	post("/receipt", readRemove, 401)
	if w = call("GET", "/v1/admin/users"+cursor, nil, admin, "", origin); w.Code != 401 {
		t.Fatal("revoked page", w.Code)
	}
	if w = call("POST", "/v1/admin/projects", pbody, admin, admin.CSRFToken, origin); w.Code != 401 {
		t.Fatal("revoked replay", w.Code)
	}
}
