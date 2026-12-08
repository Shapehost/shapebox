package userclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOperatorRegistrationReplayAndCurrentAuthorization(t *testing.T) {
	var bodies [][]byte
	denied := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.URL.Path != "/v1/machine-templates" || r.Method != "POST" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("wrong authenticated endpoint")
		}
		var body json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, append([]byte(nil), body...))
		if denied {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"template":{"id":"template"},"replayed":false}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	spec := []byte(`{"name":"Desktop","pool":"lab","artifact_policy_id":"policy","vcpus":2,"memory_mib":2048,"overhead_mib":512,"disk_mib":8192,"snapshot_mib":8192}`)
	if _, e := c.ConfigureOperator(context.Background(), "desktop-v1", "template-register", "", spec); e != nil {
		t.Fatal(e)
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.ConfigureOperator(context.Background(), "desktop-v1", "template-register", "", spec); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("restart replay changed body/key")
	}
	if _, e := c.ConfigureOperator(context.Background(), "desktop-v1", "template-register", "", bytes.Replace(spec, []byte("Desktop"), []byte("Changed"), 1)); e == nil || len(bodies) != 2 {
		t.Fatal("changed request reached server")
	}
	denied = true
	if _, e := c.ConfigureOperator(context.Background(), "desktop-v1", "template-register", "", spec); e == nil || len(bodies) != 3 {
		t.Fatal("cached response bypassed current authorization")
	}
}

func TestOperatorConfigurationPathsAndStrictSpecs(t *testing.T) {
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		paths = append(paths, r.URL.Path)
		if r.Method == "POST" {
			if r.Header.Get("X-CSRF-Token") != "secret-csrf" {
				t.Error("missing CSRF")
			}
			w.WriteHeader(204)
		} else {
			w.Write([]byte(`{"nodes":[]}`))
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "admin@example.test", "password")
	for _, tc := range []struct{ action, target, spec, path string }{
		{"node-capacity-set", "node1", `{"vcpus":4,"memory_mib":8192,"disk_mib":65536,"maintenance":false}`, "/v1/node-capacities/node1"},
		{"project-quota-set", "project1", `{"pool":"lab","machines":2,"vcpus":4,"memory_mib":4096,"disk_mib":16384}`, "/v1/project-quotas/project1"},
	} {
		result, e := c.ConfigureOperator(context.Background(), tc.action, tc.action, tc.target, []byte(tc.spec))
		if e != nil || string(result) != `{"applied":true}` || paths[len(paths)-1] != tc.path {
			t.Fatal("configuration", e, string(result))
		}
	}
	for _, spec := range []string{`{"vcpus":1,"unknown":true}`, `{} {}`, `null`, strings.Repeat("x", 65537)} {
		before := len(paths)
		_, e := c.ConfigureOperator(context.Background(), "invalid", "node-capacity-set", "node1", []byte(spec))
		if e == nil || len(paths) != before {
			t.Fatal("invalid spec sent")
		}
	}
	if _, e := c.ConfigureOperator(context.Background(), "escape", "node-capacity-set", "../foreign", []byte(`{}`)); e == nil {
		t.Fatal("path escape")
	}
	if _, e := c.OperatorInventory(context.Background(), "nodes"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.OperatorInventory(context.Background(), "sessions"); e == nil {
		t.Fatal("arbitrary inventory")
	}
}

func TestEnrollmentTicketRawPrivateOutputAndLostReply(t *testing.T) {
	calls := 0
	available := true
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		if r.URL.Path != "/v1/node-enrollments" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("enrollment endpoint")
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["pool"] != "lab" || len(body["key"].(string)) != 32 {
			t.Error("enrollment binding")
		}
		value := ""
		if available {
			value = token
		}
		json.NewEncoder(w).Encode(map[string]any{"id": strings.Repeat("a", 32), "pool": "lab", "reserved_node_id": strings.Repeat("b", 32), "expires_at": time.Now().Add(time.Minute), "token": value, "token_available": available})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "admin@example.test", "password")
	output := filepath.Join(privateDir(t), "ticket")
	result, e := c.IssueEnrollment(context.Background(), "host1", "lab", 60, output)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(output)
	if string(raw) != token+"\n" {
		t.Fatal("ticket is not node-agent raw format")
	}
	metadata, _ := json.Marshal(result)
	if strings.Contains(string(metadata), token) {
		t.Fatal("secret in metadata")
	}
	info, _ := os.Lstat(output)
	if info.Mode().Perm() != 0600 {
		t.Fatal("ticket permissions")
	}
	if _, e = c.IssueEnrollment(context.Background(), "host1", "lab", 60, output); e == nil || calls != 1 {
		t.Fatal("existing output reissued")
	}
	alias := filepath.Join(filepath.Dir(output), "alias")
	os.Symlink(output, alias)
	if _, e = c.IssueEnrollment(context.Background(), "host2", "lab", 60, alias); e == nil || calls != 1 {
		t.Fatal("symlink accepted")
	}
	available = false
	missing := filepath.Join(privateDir(t), "lost")
	_, e = c.IssueEnrollment(context.Background(), "lost", "lab", 60, missing)
	if e == nil || strings.Contains(e.Error(), token) {
		t.Fatal("lost reply accepted/leaked")
	}
	if _, e = os.Lstat(missing); !os.IsNotExist(e) {
		t.Fatal("manufactured ticket after metadata-only reply")
	}
}

func TestDesktopOnboardingExampleMatchesPortableShape(t *testing.T) {
	raw, e := os.ReadFile("../../examples/linux-onboarding/desktop-template.json")
	if e != nil {
		t.Fatal(e)
	}
	var spec machines.TemplateSpec
	if e = decodeOperatorSpec(raw, &spec); e != nil {
		t.Fatal(e)
	}
	if spec.RuntimeProfile == nil || !spec.RuntimeProfile.Valid() || spec.RuntimeProfile.SHA256() != spec.RuntimeProfileSHA256 || spec.MemoryMiB != spec.RuntimeProfile.MemoryMiB || spec.VCPUs != spec.RuntimeProfile.VCPUs || spec.DiskMiB != spec.RuntimeProfile.DiskMiB || spec.SnapshotMiB != spec.RuntimeProfile.SnapshotMiB || spec.OverheadMiB != spec.RuntimeProfile.OverheadMiB {
		t.Fatal("desktop example shape/hash differs")
	}
	if spec.NetworkMode != "restricted_ipv4_egress" {
		t.Fatal("unexpected network policy")
	}
}
