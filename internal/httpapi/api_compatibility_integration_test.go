//go:build integration

package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/telemetry"
)

func compatibilityGet(t *testing.T, f *eventFixture) func(string, int) []byte {
	t.Helper()
	handler := telemetry.Middleware(f.handler, nil, nil)
	seen := map[string]bool{}
	valid := regexp.MustCompile("^[0-9a-f]{16}$")
	return func(path string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, f.server.URL+path, nil)
		r.AddCookie(&http.Cookie{Name: f.handler.cookie, Value: f.token})
		r.Header.Set(telemetry.RequestHeader, "0123456789abcdef")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s returned %d, want %d with non-cacheable JSON", path, w.Code, status)
		}
		id := w.Header().Get(telemetry.RequestHeader)
		if !valid.MatchString(id) || id == r.Header.Get(telemetry.RequestHeader) || seen[id] {
			t.Fatalf("%s missing fresh server correlation ID", path)
		}
		seen[id] = true
		return w.Body.Bytes()
	}
}

func TestAPICompatibilityReads(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	get := compatibilityGet(t, f)
	project := "/v1/projects/" + f.project
	operation := project + "/operations/" + f.operation
	plan := "/v1/nodes/node-a/maintenance-plan"
	for _, tc := range []struct {
		path   string
		status int
		fields map[string]any
	}{
		{"/healthz", 200, map[string]any{"status": "serving"}},
		{"/readyz", 200, map[string]any{"status": "ready"}},
		{"/v1/session", 200, map[string]any{"user": nil, "csrf": nil, "expires_at": nil, "preview_enabled": false, "file_stream_enabled": false, "desktop_relay_enabled": false, "terminal_relay_enabled": true}},
		{"/v1/projects", 200, map[string]any{"projects": nil}},
		{project + "/machine-templates", 200, map[string]any{"templates": nil, "can_manage": true}},
		{plan, 200, map[string]any{"node_id": "node-a", "maintenance_mode": "active", "cordoned": false, "heartbeat_current": true}},
		{operation, 200, map[string]any{"ID": f.operation, "ProjectID": f.project, "Action": "machine.create", "Status": nil, "Revision": nil, "DesiredState": nil, "ObservedState": nil, "CreatedAt": nil}},
		{"/v2/projects", 404, map[string]any{"error": "not_found"}},
		{"/v1/version", 404, map[string]any{"error": "not_found"}},
		{"/v1/capabilities", 404, map[string]any{"error": "not_found"}},
	} {
		var response map[string]any
		if json.Unmarshal(get(tc.path, tc.status), &response) != nil {
			t.Fatalf("%s invalid JSON", tc.path)
		}
		for key, want := range tc.fields {
			if got, ok := response[key]; !ok || (want != nil && got != want) {
				t.Errorf("%s missing or unexpected %s", tc.path, key)
			}
		}
	}
	for _, path := range []string{"/v1/session?unsupported=x", operation + "?unsupported=x", plan + "?unsupported=x", project + "/machine-templates?unsupported=x", project + "/machines?unsupported=x", project + "/machines?limit=1&limit=2", project + "/machines?limit=1001", project + "/machines?limit=01", project + "/machines?id=test&view=active"} {
		var out map[string]string
		if json.Unmarshal(get(path, 400), &out) != nil || len(out) != 1 || out["error"] != "query_not_supported" {
			t.Errorf("%s unexpected query refusal", path)
		}
	}
}

func insertInventoryHistory(t *testing.T, f *eventFixture, machine string, ids ...string) *sql.Tx {
	t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	for _, id := range ids {
		for _, stmt := range []string{
			`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 SELECT 'op-'||$1,project_id,'machine.create',$1,decode(repeat('00',32),'hex'),'{}' FROM machines WHERE id=$2`,
			`INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id)
 SELECT $1,project_id,template_id,'op-'||$1,'as-'||$1,node_id,node_generation_sha256,1,1,'deleted','deleted','op-'||$1 FROM machines WHERE id=$2`,
			`INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines WHERE id=$1 AND id<>$2`,
		} {
			if _, err := tx.ExecContext(f.ctx, stmt, id, machine); err != nil {
				t.Fatal(err)
			}
		}
	}
	return tx
}

func TestAPICompatibilityInventory(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	get := compatibilityGet(t, f)
	path := "/v1/projects/" + f.project + "/machines"
	// A legacy decoder reads just the original machine list.
	var legacy struct{ Machines []struct{ ID string } }
	if json.Unmarshal(get(path, 200), &legacy) != nil || len(legacy.Machines) != 1 || legacy.Machines[0].ID != machine {
		t.Fatal("legacy list failed")
	}
	page := func(query, next string, want ...string) {
		t.Helper()
		var out struct {
			Machines []struct{ ID string }
			Next     string `json:"next_after"`
		}
		if json.Unmarshal(get(path+query, 200), &out) != nil {
			t.Fatal("invalid inventory")
		}
		var ids []string
		for _, m := range out.Machines {
			ids = append(ids, m.ID)
		}
		if !slices.Equal(ids, want) || out.Next != next {
			t.Fatalf("%s got %v and cursor %q", query, ids, out.Next)
		}
	}
	page("?id="+machine, "", machine)
	page("?id=missing", "")
	if err := insertInventoryHistory(t, f, machine, "hist-2", "hist-4", "hist-6").Commit(); err != nil {
		t.Fatal(err)
	}
	// Leave a second writer open across the first HTTP read.
	writer := insertInventoryHistory(t, f, machine, "hist-1", "hist-5")
	page("?view=history&limit=1", "hist-2", "hist-2")
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	page("?view=history&limit=2&after=hist-2", "hist-5", "hist-4", "hist-5")
	page("?view=history&limit=2&after=hist-5", "", "hist-6")
	page("?view=history&limit=1", "hist-1", "hist-1")
	page("?view=active", "", machine)
	if _, err := f.db.ExecContext(f.ctx, `DELETE FROM project_memberships WHERE project_id=$1`, f.project); err != nil {
		t.Fatal(err)
	}
	var denied map[string]string
	if json.Unmarshal(get(path+"?view=history&after=hist-2", 403), &denied) != nil || len(denied) != 1 || denied["error"] != "unauthorized" {
		t.Fatal("cursor retained access after revocation")
	}
}
