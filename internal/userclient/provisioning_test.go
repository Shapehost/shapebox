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
	if len(keys) != 2 {
		t.Fatal("invalid input reached server")
	}
}
