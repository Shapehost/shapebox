//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/qualificationtest"
	"strconv"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// androidRunningMachine registers the Android template on node-a and returns a
// running Android machine in execProject (same setup as
// TestAndroidQueueSessionBindingAndLateRevocation).
func androidRunningMachine(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, legacy Template) Machine {
	t.Helper()
	shape := hostruntime.AndroidRuntimeShape()
	raw, _ := json.Marshal(shape)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 20000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_artifact_policies SET manifest=jsonb_set(manifest,'{kernel}',to_jsonb($1::text)) WHERE id=$2`, hostruntime.AndroidKernelSHA256, legacy.Spec.ArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation}',(q.receipt->'host_generation') || jsonb_build_object('runtime_profile',$2::jsonb,'runtime_profile_sha256',$3::text,'artifacts',(SELECT manifest FROM node_artifact_policies WHERE id=$4)))`, Args: []any{string(raw), shape.SHA256(), legacy.Spec.ArtifactPolicyID}})

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	spec := TemplateSpec{Name: "android", Pool: "lab", ArtifactPolicyID: legacy.Spec.ArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	template, _, e := s.RegisterTemplate(ctx, "admin", "android", spec)
	if e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", execProject, "android", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	current, e := s.NextCommand(ctx, cert)
	if e != nil || current == nil || current.MachineID != m.ID {
		t.Fatal(current, e)
	}
	if _, e = s.AckCommand(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := runtimeReport(*current, "running", true)
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.Evidence.CgroupLimits = map[string]string{"memory.max": strconv.FormatInt(shape.MemoryBudgetMiB()<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	return m
}

// M7-03 / B10: the Android raw-access gate used to run only when a terminal or
// preview was created. Sessions, tickets, preview browser sessions and live
// attachments that existed before the gate was deployed could still be
// redeemed and reattached. The setup below builds all of that state with the
// gate disabled (emulating the pre-gate deployment), then proves every live
// step is refused with ErrRawAndroidAccess, refusals consume nothing, and the
// sessions can still be read, closed and revoked.
func TestAndroidGateRefusesPreexistingRawSessionsAtIssuanceAndAttach(t *testing.T) {
	s, db, ctx, cert, _, legacy := execStoreFixture(t)
	m := androidRunningMachine(t, s, db, ctx, cert, legacy)
	p := terminalTestPrincipal(t, db, ctx, "operator")

	rawAndroidGate = func(Command) error { return nil }
	defer func() { rawAndroidGate = refuseRawAndroid }()
	// Pre-gate terminal with an unconsumed ticket.
	pending, _, e := s.CreateTerminal(ctx, p, execProject, m.ID, "pre-gate-terminal", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	if pending, e = s.BindTerminalEpoch(ctx, p, execProject, m.ID, pending.ID, strings.Repeat("a", 32)); e != nil {
		t.Fatal(e)
	}
	pendingTicket, e := s.IssueTerminalTicket(ctx, p, execProject, m.ID, pending.ID, "control")
	if e != nil {
		t.Fatal(e)
	}
	// Pre-gate terminal with a live attachment.
	attached, _, e := s.CreateTerminal(ctx, p, execProject, m.ID, "pre-gate-attached", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	if attached, e = s.BindTerminalEpoch(ctx, p, execProject, m.ID, attached.ID, strings.Repeat("b", 32)); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueTerminalTicket(ctx, p, execProject, m.ID, attached.ID, "control")
	if e != nil {
		t.Fatal(e)
	}
	attachment, e := s.ConsumeTerminalTicketFor(ctx, p, execProject, m.ID, attached.ID, ticket.Token)
	if e != nil {
		t.Fatal(e)
	}
	// Pre-gate ready preview with an unconsumed bootstrap ticket, a browser
	// session and a live attachment.
	host := "pregate.preview.test"
	route, _, e := s.CreatePreview(ctx, p, execProject, m.ID, "pre-gate-preview", 8080, host)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.PreviewDiscovery(ctx, p, execProject, m.ID, route.ID); e != nil {
		t.Fatal(e)
	}
	if route, e = s.CompletePreviewDiscovery(ctx, cert, previewResult(route.Discovery)); e != nil {
		t.Fatal(e)
	}
	previewTicket, e := s.IssuePreviewTicket(ctx, p, execProject, m.ID, route.ID)
	if e != nil {
		t.Fatal(e)
	}
	used, e := s.IssuePreviewTicket(ctx, p, execProject, m.ID, route.ID)
	if e != nil {
		t.Fatal(e)
	}
	browser, e := s.ConsumePreviewTicket(ctx, used.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	previewAttachment, e := s.AttachPreview(ctx, browser.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	// SEC-07: preview attachments are deleted at detach; the event is kept.
	if ev := wantAudit(t, ctx, db, "preview.attach", p.User.ID, execProject, m.ID, ""); ev.Authn != "ticket" || detail(ev, "preview_route_id") != route.ID || detail(ev, "attachment_id") != previewAttachment.Identity.AttachmentID || auditMentions(t, ctx, db, browser.Token) || auditMentions(t, ctx, db, used.Token) {
		t.Fatal("preview attach event", ev)
	}
	rawAndroidGate = refuseRawAndroid // the gate is now deployed

	refused := func(step string, e error) {
		t.Helper()
		if !errors.Is(e, ErrRawAndroidAccess) {
			t.Fatalf("%s on a pre-gate Android session: %v", step, e)
		}
	}
	_, e = s.IssueTerminalTicket(ctx, p, execProject, m.ID, pending.ID, "control")
	refused("terminal ticket issuance", e)
	_, e = s.ConsumeTerminalTicketFor(ctx, p, execProject, m.ID, pending.ID, pendingTicket.Token)
	refused("terminal attach with a pre-gate ticket", e)
	_, e = s.AuthorizeTerminal(ctx, p, execProject, m.ID, attached.ID, attachment.ID, "read")
	refused("terminal dispatch on a live attachment", e)
	_, e = s.RenewTerminalAttachment(ctx, p, execProject, m.ID, attached.ID, attachment.ID)
	refused("terminal attachment renewal", e)
	_, e = s.IssuePreviewTicket(ctx, p, execProject, m.ID, route.ID)
	refused("preview bootstrap ticket issuance", e)
	_, e = s.ConsumePreviewTicket(ctx, previewTicket.Token, host)
	refused("preview bootstrap with a pre-gate ticket", e)
	_, e = s.AttachPreview(ctx, browser.Token, host)
	refused("preview attach with a pre-gate browser session", e)
	_, e = s.CheckPreviewAttachment(ctx, browser.Token, host, previewAttachment.Identity.AttachmentID)
	refused("preview attachment check", e)
	_, e = s.RenewPreviewAttachment(ctx, browser.Token, host, previewAttachment.Identity.AttachmentID)
	refused("preview attachment renewal", e)
	_, e = s.GetPreview(ctx, p, execProject, m.ID, route.ID)
	refused("preview read", e)

	var unconsumed int
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM terminal_tickets WHERE terminal_id=$1 AND consumed_at IS NULL)+(SELECT count(*) FROM preview_tickets WHERE preview_id=$2 AND consumed_at IS NULL)`, pending.ID, route.ID).Scan(&unconsumed); e != nil || unconsumed != 2 {
		t.Fatal("refusals consumed pre-gate tickets", unconsumed, e)
	}
	// Existing sessions remain visible and can be ended.
	if _, e = s.GetTerminal(ctx, p, execProject, m.ID, pending.ID); e != nil {
		t.Fatal("pre-gate terminal no longer readable", e)
	}
	if closed, e := s.CloseTerminal(ctx, p, execProject, m.ID, attached.ID); e != nil || closed.Phase != "closed" {
		t.Fatal("pre-gate terminal cannot be closed", e)
	}
	if revoked, e := s.RevokePreview(ctx, p, execProject, m.ID, route.ID); e != nil || revoked.RevokedAt == nil {
		t.Fatal("pre-gate preview cannot be revoked", e)
	}
}
