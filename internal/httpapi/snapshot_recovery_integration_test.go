//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	// Match the seeded publication so backend availability does not mask
	// the source snapshot's missing boot prerequisite.
	h.(*Handler).publicationBackend = machines.PublicationBackend{ID: "seeded-local", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	server.Config.Handler = h
	server.StartTLS()
	defer server.Close()
	for _, test := range []struct {
		project, session, query string
		status                  int
	}{
		{project, "", "", 401}, {project, viewer.SessionToken, "", 403}, {"foreign-project", admin.SessionToken, "", 403}, {project, admin.SessionToken, "", 200},
		{project, "", "?restore_page=1", 401},
		{project, viewer.SessionToken, "?restore_page=1", 403},
		{"foreign-project", admin.SessionToken, "?restore_page=1&restore_before=" + strings.Repeat("a", 32), 403},
		{project, admin.SessionToken, "?restore_page=1&restore_before=" + strings.Repeat("a", 32), 400},
		{project, admin.SessionToken, "?restore_page=1", 200},
	} {
		r, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/projects/"+test.project+"/snapshot-recovery"+test.query, nil)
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
		var released machines.PublicationRecoveryItem
		for _, item := range view.Publications {
			if item.Publication.ID == ids["released_publication"] {
				released = item
			}
		}
		if action := released.Actions["restore"]; action.Eligible || !strings.Contains(action.Reason, "pinned immutable initramfs") ||
			released.RemoteReservedMiB != 256 || released.StagingReservedMiB != 0 || released.SourceReferenceHeld {
			t.Fatal("released publication missing restore prerequisite or charge", action)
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
	t.Run("restore prerequisite", func(t *testing.T) {
		// Make the seeded policy match both disks and the kernel, with no
		// immutable initramfs. Capacity alone cannot admit this fork.
		if _, err := db.ExecContext(ctx, `INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib)
            VALUES('seeded-recovery-node',8,8192,8192);
            UPDATE node_artifact_policies SET manifest=jsonb_build_object('architecture','amd64',
            'helper',repeat('a',64),'firecracker',repeat('a',64),'jailer',repeat('a',64),
            'kernel',repeat('a',64),'rootfs',repeat('a',64),'data_disk',repeat('a',64)) WHERE pool='seeded'`); err != nil {
			t.Fatal(err)
		}
		checkRefusal := func(kind, id, session, csrf string, status int) {
			t.Helper()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/projects/"+project+"/"+kind+"/"+id+"/restore", bytes.NewBufferString(`{"key":"no-initramfs"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: session})
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", csrf)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			var answer map[string]string
			if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &answer) != nil {
				t.Fatalf("%s restore status %d, want %d", kind, resp.StatusCode, status)
			}
			if status == 409 {
				if len(answer) != 2 || answer["error"] != "no_capacity" || answer["reason"] != "snapshot_initramfs_required" {
					t.Fatal(kind, "missing prerequisite", answer)
				}
			} else if len(answer) != 1 || answer["error"] == "" || answer["error"] == "no_capacity" {
				t.Fatal(kind, "viewer received placement details")
			}
		}
		for _, tc := range []struct {
			session, csrf string
			status        int
		}{{viewer.SessionToken, viewer.CSRFToken, 403}, {admin.SessionToken, admin.CSRFToken, 409}, {admin.SessionToken, admin.CSRFToken, 409}} {
			id := ids["ready_snapshot"]
			checkRefusal("snapshots", id, tc.session, tc.csrf, tc.status)
			var refs, ops, held int
			if err := db.QueryRowContext(ctx, `SELECT
                (SELECT count(*) FROM snapshot_restore_references WHERE snapshot_id=$1),
                (SELECT count(*) FROM operations WHERE project_id=$2 AND action='machine.restore'),
                (SELECT count(*) FROM snapshot_reservations WHERE snapshot_id=$1 AND disk_mib=256 AND released_at IS NULL)`, id, project).Scan(&refs, &ops, &held); err != nil || refs != 0 || ops != 0 || held != 1 {
				t.Fatal("restore refusal changed reservations or admitted work", refs, ops, held, err)
			}

			pub := ids["released_publication"]
			checkRefusal("publications", pub, tc.session, tc.csrf, tc.status)
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT
                NOT EXISTS(SELECT FROM publication_restore_references WHERE publication_id=$1)
                AND NOT EXISTS(SELECT FROM operations WHERE project_id=$2 AND action='machine.restore.publication')
                AND EXISTS(SELECT FROM snapshot_publication_reservations
                    WHERE publication_id=$1 AND remote_mib=256 AND remote_released_at IS NULL
                    AND staging_mib=40 AND staging_released_at IS NOT NULL)
                AND EXISTS(SELECT FROM snapshot_transfer_references
                    WHERE publication_id=$1 AND snapshot_id=$3 AND released_at IS NOT NULL)
                AND EXISTS(SELECT FROM snapshot_reservations WHERE snapshot_id=$3 AND released_at IS NOT NULL)`,
				pub, project, ids["deleted_snapshot"]).Scan(&intact); err != nil || !intact {
				t.Fatal("publication restore refusal changed reservations or admitted work", err)
			}
		}
	})
}
