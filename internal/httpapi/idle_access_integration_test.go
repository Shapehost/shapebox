//go:build integration

package httpapi

import (
	"github.com/shapehost/shapebox/internal/machines"
	"testing"
)

func TestIdleTerminalEntryRefusesExplicitSuspensionWithoutCreatingSession(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	p, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.handler.machines.SetIdlePolicy(f.ctx, p, f.project, machine, machines.IdlePolicy{Version: 1, IdleSeconds: 60}); e != nil {
		t.Fatal(e)
	}
	// Exercise the public routing/auth boundary against a synthetic suspended
	// state. Actual checkpoint admission and coalescing are covered in machines.
	if _, e = f.db.ExecContext(f.ctx, `UPDATE machines SET desired_state='suspended',observed_state='suspended' WHERE id=$1`, machine); e != nil {
		t.Fatal(e)
	}
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	for _, reason := range []string{"user", "max_runtime"} {
		if _, e = f.db.ExecContext(f.ctx, `UPDATE machine_idle_policies SET suspension_reason=$2 WHERE machine_id=$1`, machine, reason); e != nil {
			t.Fatal(e)
		}
		var response struct {
			Error  string `json:"error"`
			Status string `json:"status"`
		}
		terminalPOST(t, f, path, f.token, `{"key":"same-terminal-request","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":3600000}}`, 409, &response)
		if response.Error != "resume_required" || response.Status != "resume_required" {
			t.Fatal("wrong refusal", response)
		}
	}
	var count int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM terminal_sessions WHERE machine_id=$1`, machine).Scan(&count); e != nil || count != 0 {
		t.Fatal("refusal created terminal", count, e)
	}
	terminalPOST(t, f, path, f.token, `{"key":"invalid","open_spec":{"rows":0,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":3600000}}`, 400, nil)
}
