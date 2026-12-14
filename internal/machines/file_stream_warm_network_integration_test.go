//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"testing"
	"time"
)

func networkCleanupConfig(slot int) guestprotocol.NetworkConfig {
	return guestprotocol.NetworkConfig{Slot: slot, GuestCIDR: fmt.Sprintf("10.252.0.%d/30", slot*4+2), Gateway: fmt.Sprintf("10.252.0.%d", slot*4+1), MAC: fmt.Sprintf("06:00:fc:00:%02x:02", slot), GatewayMAC: fmt.Sprintf("02:00:00:00:00:%02x", slot)}
}
func networkCleanupResumeProof(c hostruntime.ResumeCommand) *hostruntime.CheckpointNetworkEvidence {
	source := c.Manifest.Network
	target := networkCleanupConfig(source.Config.Slot%2 + 1)
	stage := hostruntime.PersistentNetworkStage{Version: 1, OperationID: c.Identity.OperationID, ClaimSHA256: strings.Repeat("7", 64), GatewayMAC: target.GatewayMAC, Config: hostruntime.PersistentNetworkConfig{TapName: "tap0", GuestIP: strings.TrimSuffix(target.GuestCIDR, "/30"), GuestCIDR: target.GuestCIDR, Gateway: target.Gateway, MAC: target.MAC, DNSServer: "1.1.1.1"}}
	q := guestprotocol.NetworkRebindRequest{Version: 1, ResumeOperationID: c.Identity.OperationID, ResumeCommandSHA256: c.SHA256(), RuntimeID: c.Identity.OperationID, GuestBootID: c.Manifest.Source.GuestBootID, AgentEpoch: source.AgentEpoch, Generation: source.RebindSequence + 1, ClaimSHA256: stage.ClaimSHA256, SourceConfig: source.Config, TargetConfig: target}
	ack := guestprotocol.NetworkRebindResult{Version: 1, RequestSHA256: q.SHA256(), GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Generation: q.Generation, Observed: guestprotocol.NetworkObservation{IfIndex: source.IfIndex, Config: target, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}}
	return &hostruntime.CheckpointNetworkEvidence{Version: 1, Stage: stage, Request: q, Acknowledgement: ack, Activation: hostruntime.PersistentNetworkActivation{Version: 1, Stage: stage}}
}

func restrictedWarmStart(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, base Template) Command {
	t.Helper()
	proof, _ := json.Marshal(fullNetworkProof())
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(jsonb_set(q.receipt,'{evidence,network}',$2::jsonb),'{evidence,network_rebind}','true'::jsonb)`, Args: []any{string(proof)}})

	spec := base.Spec
	spec.Name = "warm-network-cleanup"
	spec.NetworkMode = "restricted_ipv4_egress"
	template, _, e := s.RegisterTemplate(ctx, "admin", "warm-network-template", spec)
	if e != nil {
		t.Fatal(e)
	}
	machine, _, e := s.Create(ctx, "operator", execProject, "warm-network-machine", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	delivered, e := s.NextCommand(ctx, cert)
	if e != nil || delivered == nil || delivered.MachineID != machine.ID {
		t.Fatal("delivery", e)
	}
	start := *delivered
	if _, e = s.AckCommand(ctx, cert, start.OperationID, start.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := runtimeReport(start, "running", true)
	report.Status.NetworkMode = spec.NetworkMode
	report.Status.Evidence.Network = fullNetworkProof()
	report.Status.Evidence.NetworkRebind = true
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	return start
}

func TestFileTransferNetworkWarmCleanupDecodedHistoryAndHolds(t *testing.T) {
	s, db, ctx, cert, _, base := execStoreFixture(t)
	start := restrictedWarmStart(t, s, db, ctx, cert, base)
	principal, transfer, input := warmCleanupTransfer(t, s, db, ctx, cert, start)
	current := warmCleanupCycle(t, s, ctx, cert, start, "network-one")
	current = warmCleanupCycle(t, s, ctx, cert, current, "network-two")
	if _, e := s.ReleaseFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID); e != nil {
		t.Fatal(e)
	}
	cleanup, grant, e := s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamReleaseScope, "")
	if e != nil || cleanup.WarmCleanup == nil {
		t.Fatal("independently decoded network history refused", e)
	}
	chain := *cleanup.WarmCleanup
	if len(chain.Chain) != 2 || chain.Target.StartOperationID != current.OperationID || executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), grant, executiongrant.FileStreamWarmReleaseScope, chain, grant.Payload.IssuedAt) != nil {
		t.Fatal("wrong cleanup authority")
	}
	// Both command and suspend receipt are separately loaded from PostgreSQL. Equal
	// network values must survive different pointer identities after JSON decoding.
	var suspendRaw, resumeRaw []byte
	if e = db.QueryRowContext(ctx, `SELECT suspend_receipt,resume_receipt FROM machine_checkpoints WHERE id=$1`, chain.Chain[1].CheckpointID).Scan(&suspendRaw, &resumeRaw); e != nil {
		t.Fatal(e)
	}
	var suspended hostruntime.SuspendResult
	var resumed hostruntime.ResumeResult
	if json.Unmarshal(suspendRaw, &suspended) != nil || json.Unmarshal(resumeRaw, &resumed) != nil || !resumed.ValidFor(resumed.Command) || suspended.Manifest.Network == nil || resumed.Command.Manifest.Network == nil || suspended.Manifest.Network == resumed.Command.Manifest.Network || !suspended.Manifest.Equal(resumed.Command.Manifest) {
		t.Fatal("independent valid network snapshots not exercised")
	}
	assertHeld := func(key string) {
		t.Helper()
		held, e := s.GetFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID)
		if e != nil || held.Phase != "releasing" || held.Receipt != nil {
			t.Fatal("hold changed", e)
		}
		if _, _, e = s.CreateFileTransfer(ctx, principal, execProject, start.MachineID, key, input); !errors.Is(e, ErrQuotaExceeded) {
			t.Fatal("hold prematurely released", e)
		}
	}
	assertHeld("blocked-after-grant")
	// Keep valid network metadata but change its value in the stored snapshot. No
	// grant, background cleanup, or hold release may follow this broken binding.
	changed := suspended
	network := *suspended.Manifest.Network
	network.Config.GatewayMAC = "02:00:00:00:00:7f"
	changed.Manifest.Network = &network
	changedRaw, _ := json.Marshal(changed)
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2 WHERE id=$1`, chain.Chain[1].CheckpointID, string(changedRaw)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamLookupScope, ""); !errors.Is(e, ErrConflict) {
		t.Fatal("changed network history accepted", e)
	}
	if _, _, e = s.FileTransferCleanup(ctx); !errors.Is(e, ErrConflict) {
		t.Fatal("background cleanup accepted changed history", e)
	}
	assertHeld("blocked-after-metadata-drift")
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET suspend_receipt=$2 WHERE id=$1`, chain.Chain[1].CheckpointID, string(suspendRaw)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamLookupScope, ""); e != nil {
		t.Fatal("restored exact history", e)
	}
	hash, _ := transfer.Command.SHA256()
	receipt := fs.Receipt{Version: 2, TransferID: transfer.ID, CommandSHA256: hash, State: "released", CompletedAt: time.Now().UTC()}
	bad := receipt
	bad.CommandSHA256 = strings.Repeat("f", 64)
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: *transfer.Command, State: "released", Receipt: &bad}); e == nil {
		t.Fatal("foreign terminal receipt accepted")
	}
	assertHeld("blocked-after-bad-terminal")
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: *transfer.Command, State: "released", Receipt: &receipt}); e != nil {
		t.Fatal(e)
	}
	newer, _, e := s.CreateFileTransfer(ctx, principal, execProject, start.MachineID, "after-exact-release", input)
	if e != nil {
		t.Fatal("exact receipt did not release hold", e)
	}
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: *transfer.Command, State: "released", Receipt: &receipt}); e != nil {
		t.Fatal("terminal replay", e)
	}
	live, e := s.GetFileTransfer(ctx, principal, execProject, start.MachineID, newer.ID)
	if e != nil || live.Phase != "pending_discovery" {
		t.Fatal("old replay changed new transfer", e)
	}
	var checkpoints int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, start.MachineID).Scan(&checkpoints); e != nil || checkpoints != 2 {
		t.Fatal("file cleanup altered checkpoint debt", checkpoints, e)
	}
}
