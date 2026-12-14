//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestSnapshotRecoveryHTTPProjectIsolation(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	admin, e := svc.RedeemBootstrap(ctx, token, "recovery-admin@example.test", "long recovery test password", "Lab")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := svc.Projects(ctx, admin.SessionToken)
	if e != nil || len(projects) != 1 {
		t.Fatal(e)
	}
	project := projects[0].ID
	if _, e = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) SELECT 'recovery-viewer','recovery-viewer@example.test',password_hash FROM auth_users WHERE id=$1`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'recovery-viewer','viewer')`, project); e != nil {
		t.Fatal(e)
	}
	viewer, e := svc.Login(ctx, "recovery-viewer@example.test", "long recovery test password")
	if e != nil {
		t.Fatal(e)
	}
	ids := seedRecoveryBrowser(t, ctx, db, project, admin.User.ID)
	if _, e := db.ExecContext(ctx, `UPDATE disk_snapshots SET manifest='{"error":"PRIVATE_PAYLOAD"}' WHERE id IN ($1,$2)`, ids["held_snapshot"], ids["stale_snapshot"]); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	h, e := NewWithMachines(svc, config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}, nil, machines.NewStore(db))
	if e != nil {
		t.Fatal(e)
	}
	server.Config.Handler = h
	server.StartTLS()
	defer server.Close()
	for _, test := range []struct {
		project, session string
		status           int
	}{{project, "", 401}, {project, viewer.SessionToken, 403}, {"foreign-project", admin.SessionToken, 403}, {project, admin.SessionToken, 200}} {
		r, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/projects/"+test.project+"/snapshot-recovery", nil)
		if e != nil {
			t.Fatal(e)
		}
		if test.session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: test.session})
		}
		response, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || bytes.Contains(body, []byte("PRIVATE_PAYLOAD")) || bytes.Contains(body, []byte("json:")) {
			t.Fatal("recovery response exposed invalid data", err)
		}
		if response.StatusCode != test.status {
			t.Fatal("project response", test.project, response.StatusCode, test.status)
		}
		if test.status == 200 && response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("recovery response cacheable")
		}
		if test.status != 200 {
			if bytes.Contains(body, []byte(ids["held_snapshot"])) {
				t.Fatal("unauthorized recovery data")
			}
			continue
		}
		var view machines.SnapshotRecoveryView
		if err := json.Unmarshal(body, &view); err != nil || len(view.Snapshots) != 4 || len(view.Publications) != 4 {
			t.Fatal("incomplete recovery view", err)
		}
		items := map[string]machines.SnapshotRecoveryItem{}
		for _, v := range view.Snapshots {
			items[v.Snapshot.ID] = v
		}
		damaged, healthy := items[ids["held_snapshot"]], items[ids["ready_snapshot"]]
		if !damaged.ManifestInvalid || damaged.Snapshot.Manifest != nil || damaged.Snapshot.ManifestSHA256 != "" || damaged.LocalAvailable || damaged.LocalReservedMiB != 256 || damaged.TransferReferences != 1 || damaged.Snapshot.ProjectID != project {
			t.Fatal("bad damaged item")
		}
		for _, name := range []string{"restore", "publish", "delete"} {
			if action := damaged.Actions[name]; action.Eligible || action.Reason == "" {
				t.Error("bad recovery action", name)
			}
		}
		if !healthy.LocalAvailable || healthy.ManifestInvalid || healthy.Snapshot.Manifest == nil || !healthy.Actions["delete"].Eligible {
			t.Fatal("healthy item lost")
		}
	}

	// Use a damaged row without a live reference. A reference would
	// independently prevent delete even if the decoder failed open.
	path := origin + "/v1/projects/" + project + "/snapshots/" + ids["stale_snapshot"]
	for _, suffix := range []string{"", "/delete"} {
		method := http.MethodGet
		var payload io.Reader
		if suffix != "" {
			method = http.MethodPost
			payload = bytes.NewBufferString(`{"key":"damaged-delete"}`)
		}
		req, err := http.NewRequestWithContext(ctx, method, path+suffix, payload)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: admin.SessionToken})
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", admin.CSRFToken)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		var result map[string]string
		if err != nil || resp.StatusCode != http.StatusConflict || json.Unmarshal(body, &result) != nil || len(result) != 1 || result["error"] != "conflict" {
			t.Fatal("unexpected authoritative response", method, resp.StatusCode, err)
		}
	}
}
