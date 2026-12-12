//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMachineHTTPProjectRolesAndCSRF(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	admin, e := svc.RedeemBootstrap(ctx, token, "machine-admin@example.test", "long machine test password", "Lab")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := svc.Projects(ctx, admin.SessionToken)
	if e != nil || len(projects) != 1 {
		t.Fatal(projects, e)
	}
	project := projects[0].ID
	if _, e = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) SELECT 'machine-viewer','machine-viewer@example.test',password_hash FROM auth_users WHERE id=$1`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'machine-viewer','viewer')`, project); e != nil {
		t.Fatal(e)
	}
	viewer, e := svc.Login(ctx, "machine-viewer@example.test", "long machine test password")
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	handler, e := NewWithMachines(svc, config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}, nil, machines.NewStore(db))
	if e != nil {
		t.Fatal(e)
	}
	server.Config.Handler = handler
	server.StartTLS()
	defer server.Close()
	request := func(method, path string, body any, session, csrf string) int {
		t.Helper()
		raw, _ := json.Marshal(body)
		r, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: session})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		response, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		return response.StatusCode
	}

	discoveryPath := "/v1/projects/" + project + "/machine-templates"
	if status := request("GET", discoveryPath, nil, "", ""); status != 401 {
		t.Fatal("anonymous catalog", status)
	}
	if status := request("GET", "/v1/projects/foreign/machine-templates", nil, admin.SessionToken, ""); status != 403 {
		t.Fatal("admin catalog fallback", status)
	}
	for _, test := range []struct {
		session string
		manage  bool
	}{{viewer.SessionToken, false}, {admin.SessionToken, true}} {
		r, e := http.NewRequestWithContext(ctx, "GET", server.URL+discoveryPath, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: test.session})
		response, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		var catalog machines.TemplateDiscovery
		e = json.NewDecoder(response.Body).Decode(&catalog)
		response.Body.Close()
		if e != nil || response.StatusCode != 200 || catalog.CanManage != test.manage || catalog.Templates == nil || len(catalog.Templates) != 0 {
			t.Fatal("catalog response", catalog, response.StatusCode, e)
		}
	}
	path := "/v1/projects/" + project + "/machines"
	for _, query := range []string{"?view=active&limit=1", "?view=history&after=a", "?id=a"} {
		if status := request("GET", path+query, nil, viewer.SessionToken, ""); status != 200 {
			t.Fatal(query, status)
		}
		if status := request("GET", "/v1/projects/foreign/machines"+query, nil, viewer.SessionToken, ""); status != 403 {
			t.Fatal(query, status)
		}
	}
	stopPath := path + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/stop"
	for _, test := range []struct {
		session, csrf string
		want          int
	}{{"", "", 401}, {admin.SessionToken, "", 403}, {viewer.SessionToken, viewer.CSRFToken, 403}} {
		if status := request("POST", stopPath, map[string]string{"key": "stop"}, test.session, test.csrf); status != test.want {
			t.Fatal("stop authorization", status, test.want)
		}
	}
	deletePath := path + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/delete"
	for _, test := range []struct {
		session, csrf string
		want          int
	}{{"", "", 401}, {admin.SessionToken, "", 403}, {viewer.SessionToken, viewer.CSRFToken, 403}} {
		if status := request("POST", deletePath, map[string]string{"key": "delete"}, test.session, test.csrf); status != test.want {
			t.Fatal("delete authorization", status, test.want)
		}
	}
	create := map[string]string{"key": "request", "template_id": "missing"}
	if status := request("POST", path, create, "", ""); status != 401 {
		t.Fatal(status)
	}
	if status := request("POST", path, create, admin.SessionToken, ""); status != 403 {
		t.Fatal(status)
	}
	if status := request("POST", path, create, viewer.SessionToken, viewer.CSRFToken); status != 403 {
		t.Fatal(status)
	}
	if status := request("GET", path, nil, viewer.SessionToken, ""); status != 200 {
		t.Fatal(status)
	}
	if status := request("GET", "/v1/projects/foreign/machines", nil, viewer.SessionToken, ""); status != 403 {
		t.Fatal(status)
	}
	quota := machines.Quota{Pool: "lab", Machines: 2, VCPUs: 2, MemoryMiB: 2048, DiskMiB: 4096}
	if status := request("POST", "/v1/project-quotas/"+project, quota, viewer.SessionToken, viewer.CSRFToken); status != 403 {
		t.Fatal(status)
	}
	if status := request("POST", "/v1/project-quotas/"+project, quota, admin.SessionToken, admin.CSRFToken); status != 204 {
		t.Fatal(status)
	}
	if status := request("POST", path, map[string]string{"key": "request", "template_id": "missing", "node_id": "untrusted"}, admin.SessionToken, admin.CSRFToken); status != 400 {
		t.Fatal(status)
	}
	execPath := "/v1/projects/" + project + "/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/exec"
	execBody := map[string]any{"key": "exec-request", "argv": []string{"/bin/true"}, "env": []string{}, "cwd": "/", "timeout_ms": 1000, "max_output_bytes": 1024}
	for _, test := range []struct {
		method, path, session, csrf string
		body                        any
		want                        int
	}{
		{"POST", execPath, "", "", execBody, 401},
		{"POST", execPath, admin.SessionToken, "", execBody, 403},
		{"POST", execPath, viewer.SessionToken, viewer.CSRFToken, execBody, 403},
		{"GET", execPath + "/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", viewer.SessionToken, "", nil, 403},
		{"POST", "/v1/projects/foreign/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/exec", admin.SessionToken, admin.CSRFToken, execBody, 403},
		{"POST", execPath, admin.SessionToken, admin.CSRFToken, map[string]any{"key": "bad", "socket": "/foreign"}, 400},
	} {
		if got := request(test.method, test.path, test.body, test.session, test.csrf); got != test.want {
			t.Fatalf("private exec boundary %s got %d want %d", test.method, got, test.want)
		}
	}
	filePath := "/v1/projects/" + project + "/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files"
	fileBody := map[string]any{"key": "file-request", "action": "get", "name": "data.bin", "timeout_ms": 1000}
	for _, test := range []struct {
		method, path, session, csrf string
		body                        any
		want                        int
	}{
		{"POST", filePath, "", "", fileBody, 401},
		{"POST", filePath, admin.SessionToken, "", fileBody, 403},
		{"POST", filePath, viewer.SessionToken, viewer.CSRFToken, fileBody, 403},
		{"GET", filePath + "/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", viewer.SessionToken, "", nil, 403},
		{"POST", "/v1/projects/foreign/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files", admin.SessionToken, admin.CSRFToken, fileBody, 403},
		{"POST", filePath, admin.SessionToken, admin.CSRFToken, map[string]any{"key": "bad", "socket": "/foreign"}, 400},
	} {
		if got := request(test.method, test.path, test.body, test.session, test.csrf); got != test.want {
			t.Fatalf("private file boundary %s got %d want %d", test.method, got, test.want)
		}
	}
	snapshotPath := "/v1/projects/" + project + "/snapshots"
	capturePath := "/v1/projects/" + project + "/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/snapshots"
	for _, test := range []struct {
		method, path, session, csrf string
		body                        any
		want                        int
	}{
		{"GET", snapshotPath, "", "", nil, 401},
		{"GET", snapshotPath, viewer.SessionToken, "", nil, 403},
		{"GET", snapshotPath, admin.SessionToken, "", nil, 200},
		{"GET", "/v1/projects/foreign/snapshots", admin.SessionToken, "", nil, 403},
		{"POST", "/v1/projects/" + project + "/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/publication-restore-abort", viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "abort"}, 403},
		{"POST", "/v1/projects/" + project + "/machines/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/publication-restore-abort", admin.SessionToken, "", map[string]any{"key": "abort"}, 403},
		{"POST", capturePath, admin.SessionToken, "", map[string]any{"key": "snapshot"}, 403},
		{"POST", capturePath, viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "snapshot"}, 403},
		{"POST", capturePath, admin.SessionToken, admin.CSRFToken, map[string]any{"key": "snapshot", "path": "/foreign"}, 400},
		{"POST", snapshotPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/restore", viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "restore"}, 403},
		{"POST", snapshotPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/delete", viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "delete"}, 403},
	} {
		if got := request(test.method, test.path, test.body, test.session, test.csrf); got != test.want {
			t.Fatalf("snapshot boundary %s %s got %d want %d", test.method, test.path, got, test.want)
		}
	}
	publicationPath := "/v1/projects/" + project + "/publications"
	publishPath := snapshotPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/publications"
	for _, test := range []struct {
		method, path, session, csrf string
		body                        any
		want                        int
	}{
		{"GET", publicationPath, "", "", nil, 401},
		{"GET", publicationPath, viewer.SessionToken, "", nil, 403},
		{"GET", publicationPath, admin.SessionToken, "", nil, 200},
		{"GET", "/v1/projects/foreign/publications", admin.SessionToken, "", nil, 403},
		{"POST", publishPath, admin.SessionToken, "", map[string]any{"key": "pub"}, 403},
		{"POST", publishPath, admin.SessionToken, admin.CSRFToken, map[string]any{"key": "pub", "endpoint": "http://foreign"}, 400},
		{"POST", publicationPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cancel", viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "cancel"}, 403},
		{"POST", publicationPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/restore", viewer.SessionToken, viewer.CSRFToken, map[string]any{"key": "restore"}, 403},
		{"POST", publicationPath + "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/restore", admin.SessionToken, "", map[string]any{"key": "restore"}, 403},
		{"POST", "/v1/publication-quotas/" + project, viewer.SessionToken, viewer.CSRFToken, map[string]any{"remote_mib": 10, "pending_limit": 1}, 403},
		{"POST", "/v1/publication-quotas/" + project, admin.SessionToken, "", map[string]any{"remote_mib": 10, "pending_limit": 1}, 403},
	} {
		if got := request(test.method, test.path, test.body, test.session, test.csrf); got != test.want {
			t.Fatalf("publication boundary %s got%d want%d", test.path, got, test.want)
		}
	}
	var count int
	if e = db.QueryRowContext(ctx, "SELECT count(*) FROM machines").Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}
