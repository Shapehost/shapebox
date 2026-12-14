//go:build integration

package httpapi

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestTerminalGatewayIdleAccounting(t *testing.T) {
	f, id, ctx, _, unknown := terminalGatewayFixture(t)
	p, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	s := f.handler.machines
	_, err = s.SetIdlePolicy(ctx, p, f.project, id, machines.IdlePolicy{Version: 1, IdleSeconds: 60, MaxRuntimeSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	policy := func() machines.IdleState {
		t.Helper()
		v, err := s.GetIdlePolicy(ctx, p, f.project, id)
		if err != nil || v.LastActivityAt == nil || v.IdleDeadline == nil || v.MaxRuntimeDeadline == nil {
			t.Fatal("missing policy", err)
		}
		return v
	}
	before := policy()
	unchanged := func(where string) {
		t.Helper()
		now := policy()
		if !now.LastActivityAt.Equal(*before.LastActivityAt) || !now.IdleDeadline.Equal(*before.IdleDeadline) || !now.MaxRuntimeDeadline.Equal(*before.MaxRuntimeDeadline) {
			t.Fatal(where, "advanced activity or a deadline")
		}
	}
	base := "/v1/projects/" + f.project + "/machines/" + id + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"activity","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &ticket)
	c := terminalBrowser(t, f, path, f.token, ticket.Ticket)
	var opened guestpty.Result
	if err = terminalRead(ctx, c, &opened); err != nil || opened.Status != "running" {
		t.Fatal("open", err)
	}
	unchanged("attachment")
	send := func(q terminalFrame, status string) {
		t.Helper()
		if err := terminalWrite(ctx, c, q); err != nil {
			t.Fatal(err)
		}
		var result guestpty.Result
		if err := terminalRead(ctx, c, &result); err != nil || result.Status != status {
			t.Fatal(q.Op, result.Status, err)
		}
		if q.Op == "read" && len(result.Data) == 0 {
			t.Fatal("missing passive output")
		}
	}
	for range 3 {
		send(terminalFrame{Op: "read", MaxBytes: 128}, "running")
	}
	unchanged("output polling")
	send(terminalFrame{Op: "resize", Sequence: 1, Rows: 24, Cols: 80}, "running")
	unchanged("resize")
	lease, err := s.AcquireKeepalive(ctx, p, f.project, id, "idle-test", 60)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := s.RenewKeepalive(ctx, p, f.project, id, lease.ID, 90)
	if err != nil || !renewed.ExpiresAt.After(lease.ExpiresAt) {
		t.Fatal("renewal", err)
	}
	unchanged("lease renewal")
	if _, err = s.ReleaseKeepalive(ctx, p, f.project, id, lease.ID); err != nil {
		t.Fatal(err)
	}
	unchanged("lease release")
	q := terminalFrame{Op: "input", Sequence: 2, Data: []byte("x")}
	send(q, "running")
	after := policy()
	if !after.LastActivityAt.After(*before.LastActivityAt) || !after.IdleDeadline.Equal(after.LastActivityAt.Add(time.Minute)) || !after.MaxRuntimeDeadline.Equal(*before.MaxRuntimeDeadline) {
		t.Fatal("input did not move only idle deadline")
	}
	before = after
	send(q, "running")
	unchanged("input replay")
	unknown.Store(true)
	send(terminalFrame{Op: "input", Sequence: 3, Data: []byte("y")}, "unknown")
	unchanged("unconfirmed input")
}
