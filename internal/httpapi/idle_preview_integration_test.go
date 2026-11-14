//go:build integration

package httpapi

import (
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/previeworigin"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"testing"
)

func TestIdlePreviewEntryPreservesExplicitSuspension(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	f.handler.previewBroker = previewrelay.New(f.ctx)
	f.handler.previewContext = f.ctx
	f.handler.previewManagementSlots = make(chan struct{}, 16)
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
