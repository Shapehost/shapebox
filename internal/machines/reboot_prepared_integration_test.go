//go:build integration

package machines

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestRebootPreparedAuthorizationPreservesHoldsAndBindsReadySession(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal(e)
	}
	r := input.Registration
	observed := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), observed); e != nil {
		t.Fatal(e)
	}
	command, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "prepared", true)
	if e != nil {
		t.Fatal(e)
	}
	snapshot := func() string {
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('retirement',to_jsonb(t),'reservation',to_jsonb(r),'machine',to_jsonb(m))::text FROM machine_reboot_retirements t JOIN machine_reservations r ON r.machine_id=t.machine_id JOIN machines m ON m.id=t.machine_id WHERE t.operation_id=$1`, command.OperationID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := snapshot()
	authority, e := s.AuthorizeRebootPreparation(ctx, cert, command.OperationID)
	if e != nil {
		t.Fatal(e)
	}
	if authority.Grant.Payload.Scope != executiongrant.RebootPreparationScope || authority.Grant.Payload.ExpiresAt.Sub(authority.Grant.Payload.IssuedAt) <= 30*time.Second {
		t.Fatal("preparation scope/window")
	}
	if _, e = s.AuthorizeRebootPreparation(ctx, nil, command.OperationID); e == nil {
		t.Fatal("unauthenticated preparation")
	}
	now := time.Now().UTC()
	prepared := hostruntime.RebootPreparation{Version: 1, Nonce: strings.Repeat("1", 32), OperationID: command.OperationID, CommandSHA256: command.SHA256For(input.Graph), GraphSHA256: input.Graph.SHA256(), CurrentGenerationSHA256: r.CurrentGenerationSHA256, ReadyAt: now, ExpiresAt: now.Add(30 * time.Second)}
	final, e := s.AuthorizePreparedReboot(ctx, cert, prepared)
	if e != nil {
		t.Fatal(e)
	}
	grant := final.Grant.Payload
	if grant.Scope != executiongrant.RebootPreparedRetirementScope || grant.CommandSHA256 != prepared.SHA256() || grant.ExpiresAt.Sub(grant.IssuedAt) > 30*time.Second || grant.ExpiresAt.After(prepared.ExpiresAt) {
		t.Fatal("final authority not session/window bound")
	}
	for _, mutate := range []func(*hostruntime.RebootPreparation){func(p *hostruntime.RebootPreparation) { p.GraphSHA256 = strings.Repeat("f", 64) }, func(p *hostruntime.RebootPreparation) { p.CurrentGenerationSHA256 = strings.Repeat("f", 64) }, func(p *hostruntime.RebootPreparation) { p.ExpiresAt = p.ReadyAt.Add(31 * time.Second) }, func(p *hostruntime.RebootPreparation) {
		p.ReadyAt = p.ReadyAt.Add(-time.Minute)
		p.ExpiresAt = p.ReadyAt.Add(time.Second)
	}} {
		bad := prepared
		mutate(&bad)
		if _, e = s.AuthorizePreparedReboot(ctx, cert, bad); e == nil {
			t.Fatal("invalid preparation authorized")
		}
	}
	if snapshot() != before {
		t.Fatal("preparation/final authorization changed holds or fence")
	}
	result := hostruntime.RebootRetirementResult{Version: command.Version, CommandSHA256: command.SHA256For(input.Graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, result); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeRebootPreparation(ctx, cert, command.OperationID); e == nil {
		t.Fatal("completed operation prepared again")
	}
	if _, e = s.AuthorizePreparedReboot(ctx, cert, prepared); e == nil {
		t.Fatal("completed operation granted prepared authority")
	}
	if receipt, e := s.RebootRetirementReceipt(ctx, cert, command.OperationID); e != nil || !receipt.Valid() {
		t.Fatal("receipt retrieval failed", e)
	}
}
