package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProvisioningPrivateMetadataAndServerReplay(t *testing.T) {
	var keys []string
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("missing csrf")
		}
		var b struct {
			Key      string `json:"key"`
			Password string `json:"password"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		keys = append(keys, b.Key)
		paths = append(paths, r.URL.Path)
		if b.Password != "private provisioning password" {
			t.Error("missing password")
		}
		if len(keys) > 1 {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"provisioning_conflict"}`))
			return
		}
		w.Write([]byte(`{"id":"receipt"}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	ctx := context.Background()
	if e := c.Login(ctx, "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	raw := []byte(`{"email":"ordinary@example.test","password":"private provisioning password"}`)
	if _, e := c.Provision(ctx, "new-user", "user-create", "", "", raw); e != nil {
		t.Fatal(e)
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.Provision(ctx, "new-user", "user-create", "", "", raw); e == nil {
		t.Fatal("replay did not reach server")
	}
	if len(keys) != 2 || keys[0] != keys[1] || paths[0] != "/v1/admin/users" {
		t.Fatal("durable request changed")
	}
	e := filepath.WalkDir(dir, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if bytes.Contains(b, []byte("private provisioning password")) {
			t.Error("password persisted")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	for _, invalid := range []string{`{"email":"a@b.test","platform_admin":true}`, `null`, `{} {}`, strings.Repeat("x", 65537)} {
		if _, e := c.Provision(ctx, "invalid", "user-create", "", "", []byte(invalid)); e == nil {
			t.Fatal("accepted malformed input")
		}
	}
	for _, tc := range []struct{ action, project, user string }{
		{"project-create", "", ""}, {"user-create", "", ""}, {"user-disable", "", strings.Repeat("a", 32)},
		{"member-set", strings.Repeat("a", 32), strings.Repeat("b", 32)},
	} {
		if _, err := c.Provision(ctx, "invalid", tc.action, tc.project, tc.user, []byte(`{"expected_role":"viewer"}`)); err == nil {
			t.Fatal("accepted invalid expected_role usage", tc.action)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "request-operator-invalid.json")); !os.IsNotExist(err) {
		t.Fatal("invalid spec reserved a request name", err)
	}
	if len(keys) != 2 {
		t.Fatal("invalid input reached server")
	}
}

func TestProvisionUserDisableRouteAndTarget(t *testing.T) {
	var paths, keys []string
	var specs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		var b struct {
			Key      string          `json:"key"`
			Spec     json.RawMessage `json:"spec"`
			Password string          `json:"password"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		if b.Password != "" {
			t.Error("password sent for disable")
		}
		paths, keys, specs = append(paths, r.URL.Path), append(keys, b.Key), append(specs, string(b.Spec))
		w.Write([]byte(`{"id":"receipt","action":"user.disable"}`))
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx := context.Background()
	if e := c.Login(ctx, "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	user := strings.Repeat("ab", 16)
	if _, e := c.Provision(ctx, "disable-one", "user-disable", "", user, []byte(`{}`)); e != nil {
		t.Fatal(e)
	}
	if len(paths) != 1 || paths[0] != "/v1/admin/users/"+user+"/disable" || specs[0] != `{}` {
		t.Fatal("disable request", paths, specs)
	}
	// Another target under the same request name is a different operation.
	other := strings.Repeat("cd", 16)
	if _, e := c.Provision(ctx, "disable-one", "user-disable", "", other, []byte(`{}`)); e == nil {
		t.Fatal("request name reused for another account")
	}
	for _, bad := range []struct{ project, user, raw string }{
		{"", "", `{}`},
		{"", "not-an-id", `{}`},
		{user, user, `{}`},
		{"", user, `{"role":"viewer"}`},
		{"", user, `{"email":"a@b.test"}`},
		{"", user, `{"password":"never for disable"}`},
	} {
		if _, e := c.Provision(ctx, "bad", "user-disable", bad.project, bad.user, []byte(bad.raw)); e == nil {
			t.Fatal("invalid disable accepted", bad)
		}
	}
	if len(paths) != 1 {
		t.Fatal("invalid input reached server", paths)
	}
}

func TestProvisionInventoryPages(t *testing.T) {
	id := strings.Repeat("12ab", 8)
	const page = `{"entries":[],"truncated":false}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.RequestURI {
		case "POST /v1/login":
			loginResponse(w)
		case "GET /v1/admin/users":
			w.Write([]byte(page))
		default:
			t.Error("unexpected request", r.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if err := c.Login(t.Context(), "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	if got, err := c.ProvisionInventory(t.Context(), "admin-users", ""); err != nil || string(got) != page {
		t.Fatal("legacy first page", string(got), err)
	}
	for _, after := range []string{id[:31], id + "0", strings.ToUpper(id), id + "\n", id + "&limit=1", strings.Repeat("z", 32)} {
		if _, err := c.ProvisionInventoryPage(t.Context(), "admin-users", "", after); err == nil {
			t.Errorf("accepted invalid cursor %q", after)
		}
	}
	for _, target := range []struct{ action, project string }{
		{"admin-projects", id}, {"project-members", ""}, {"project-members", id + "?"}, {"member-remove", id},
	} {
		if _, err := c.ProvisionInventoryPage(t.Context(), target.action, target.project, id); err == nil {
			t.Errorf("accepted invalid target %+v", target)
		}
	}
}

func TestProvisionMemberReceiptRequiresExactReply(t *testing.T) {
	project, user := strings.Repeat("a", 32), strings.Repeat("b", 32)
	base := `{"id":"cccccccccccccccccccccccccccccccc","created_at":"2026-12-29T10:00:00Z","action":"member.remove","project_id":"` + project + `","user_id":"` + user + `"`
	read := func(body string) (json.RawMessage, error) {
		return membershipReceiptResponse([]byte(body), "member.remove", project, user, "")
	}
	if _, err := read(base + "}"); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{}`,
		strings.Replace(base, "member.remove", "member.set", 1) + "}",
		strings.Replace(base, project, user, 1) + "}",
		strings.Replace(base, user, project, 1) + "}",
		strings.Replace(base, strings.Repeat("c", 32), "short", 1) + "}",
		strings.Replace(base, "2026-12-29T10:00:00Z", "0001-01-01T00:00:00Z", 1) + "}",
		base + `,"role":"operator"}`,
		base + `,"Action":"member.remove"}`,
		base + `,"unexpected":true}`,
	} {
		if got, err := read(body); err == nil || len(got) != 0 {
			t.Fatal("returned an unbound or malformed receipt")
		}
	}
}

func TestProvisionMemberSpecStrict(t *testing.T) {
	for _, role := range []string{"absent", "owner", "admin", "operator", "viewer"} {
		spec, err := decodeMemberSpec([]byte(`{"role":"admin","expected_role":"`+role+`"}`), true)
		if err != nil || string(spec.ExpectedRole) != role || spec.Role != "admin" {
			t.Fatal(role, spec, err)
		}
	}
	for _, raw := range []string{
		`{"expected_role":null}`, `{"expected_role":""}`, `{"expected_role":true}`,
		`{"expected_role":"Owner"}`, `{"expected_role":" absent"}`, `{"expected_role":"platform_admin"}`,
		`{"expected_role":"abs\u0065nt"}`, `{"expected_rol\u0065":"viewer"}`,
		`{"EXPECTED_ROLE":"admin"}`, `{"expected_role":"admin","expected_role":"viewer"}`,
		`{"expected_role":"owner","role":null}`, `{"expected_role":"viewer","password":""}`,
		`{"expected_role":"viewer"} {}`,
	} {
		if _, err := decodeMemberSpec([]byte(raw), false); err == nil {
			t.Errorf("accepted removal %s", raw)
		}
	}
	for _, raw := range []string{
		`{"expected_role":"admin"}`, `{"role":"absent"}`, `{"role":"viewer","role":"admin"}`,
		`{"role":"viewer","expected_role":"admin","expected_role":"absent"}`,
		`{"role":"viewer","expected_role":null}`, `{"role":"viewer","email":""}`,
	} {
		if _, err := decodeMemberSpec([]byte(raw), true); err == nil {
			t.Errorf("accepted assignment %s", raw)
		}
	}
}
