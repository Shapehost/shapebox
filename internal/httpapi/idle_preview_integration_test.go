//go:build integration

package httpapi

import (
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"testing"
)

func TestIdlePreviewEntryPreservesExplicitSuspension(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	f.handler.previewBroker = previewrelay.New(f.ctx)
	f.handler.previewContext = f.ctx
	f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
	policy, e := previeworigin.New("https://console.control.test", "https://apps.preview.test")
	if e != nil {
		t.Fatal(e)
	}
	f.handler.previewPolicy = &policy
	p, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.handler.machines.SetIdlePolicy(f.ctx, p, f.project, machine, machines.IdlePolicy{Version: 1, IdleSeconds: 60}); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE machines SET desired_state='suspended',observed_state='suspended' WHERE id=$1`, machine); e != nil {
		t.Fatal(e)
	}
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/previews"
	for _, reason := range []string{"user", "max_runtime"} {
		if _, e = f.db.ExecContext(f.ctx, `UPDATE machine_idle_policies SET suspension_reason=$2 WHERE machine_id=$1`, machine, reason); e != nil {
			t.Fatal(e)
		}
		var response struct {
			Error  string `json:"error"`
			Status string `json:"status"`
		}
		terminalPOST(t, f, path, f.token, `{"key":"preview-wake","port":8080}`, 409, &response)
		if response.Error != "resume_required" || response.Status != "resume_required" {
			t.Fatal(response)
		}
	}
	terminalPOST(t, f, path, f.token, `{"key":"preview-wake","port":0}`, 400, nil)
	var count int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM preview_routes WHERE machine_id=$1`, machine).Scan(&count); e != nil || count != 0 {
		t.Fatal("refused access created route", count, e)
	}
}

func TestIdlePreviewForeignProjectOwnerDeniedWithoutMutation(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	f.handler.previewBroker = previewrelay.New(f.ctx)
	f.handler.previewContext = f.ctx
	f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
	policy, err := previeworigin.New("https://console.control.test", "https://apps.preview.test")
	if err != nil {
		t.Fatal(err)
	}
	f.handler.previewPolicy = &policy
	p, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	const foreignProject = "fedcba9876543210fedcba9876543210"
	if _, err = f.db.ExecContext(f.ctx, `INSERT INTO projects(id,name) VALUES($1,'Other owned project')`, foreignProject); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, foreignProject, p.User.ID); err != nil {
		t.Fatal(err)
	}
	var owners int
	if err = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM project_memberships WHERE project_id IN ($1,$2) AND user_id=$3 AND role='owner'`, f.project, foreignProject, p.User.ID).Scan(&owners); err != nil || owners != 2 {
		t.Fatal("expected ownership in both projects", owners, err)
	}
	if _, err = f.handler.machines.SetIdlePolicy(f.ctx, p, f.project, machine, machines.IdlePolicy{Version: 1, IdleSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE machines SET desired_state='suspended',observed_state='suspended' WHERE id=$1`, machine); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE machine_idle_policies SET suspension_reason='idle' WHERE machine_id=$1`, machine); err != nil {
		t.Fatal(err)
	}
	// Capture complete rows, including reservation release fields and operation
	// identities, rather than only counts that could hide replacement or release.
	snapshot := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, table := range []string{"machines", "machine_idle_policies", "operations", "machine_checkpoints", "machine_reservations", "machine_checkpoint_reservations", "snapshot_reservations", "snapshot_publication_reservations", "preview_routes"} {
			var value string
			if err := f.db.QueryRowContext(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+table+` r`).Scan(&value); err != nil {
				t.Fatal(err)
			}
			out[table] = value
		}
		return out
	}
	before := snapshot()
	var response struct {
		Error string `json:"error"`
	}
	terminalPOST(t, f, "/v1/projects/"+foreignProject+"/machines/"+machine+"/previews", f.token, `{"key":"foreign-preview-wake","port":8080}`, 403, &response)
	if response.Error != "unauthorized" {
		t.Fatalf("unexpected denial: %s", response.Error)
	}
	for table, after := range snapshot() {
		if after != before[table] {
			t.Errorf("denied request mutated %s", table)
		}
	}
}
