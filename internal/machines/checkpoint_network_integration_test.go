//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointNetworkCapabilityAndDiscoveryBinding(t *testing.T) {
	s, db, ctx, cert, _, base := execStoreFixture(t)
	setQualification := func(enabled bool) {
		t.Helper()
		raw, _ := json.Marshal(fullNetworkProof())
		requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(jsonb_set(q.receipt,'{evidence,network}',$2::jsonb),'{evidence,network_rebind}',$3::jsonb)`, Args: []any{string(raw), enabled}})

	}
	setQualification(true)
	spec := base.Spec
	spec.Name = "checkpoint-network"
	spec.NetworkMode = "restricted_ipv4_egress"
	template, _, err := s.RegisterTemplate(ctx, "admin", "checkpoint-network-template", spec)
	if err != nil {
		t.Fatal(err)
	}
	machine, _, err := s.Create(ctx, "operator", execProject, "network-machine", template.ID)
	if err != nil {
		t.Fatal(err)
	}
	command, err := s.NextCommand(ctx, cert)
	if err != nil || command == nil || command.MachineID != machine.ID {
		t.Fatal("network delivery", err)
	}
	c := *command
	if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	report := runtimeReport(c, "running", true)
	report.Status.NetworkMode = spec.NetworkMode
	report.Status.Evidence.Network = fullNetworkProof()
	report.Status.Evidence.NetworkRebind = true
	if _, _, err = s.ObserveRuntime(ctx, cert, report); err != nil {
		t.Fatal(err)
	}
	setSource := func(enabled bool) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET report=jsonb_set(report,'{status,evidence,network_rebind}',$2::jsonb) WHERE operation_id=$1`, c.OperationID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	setSource(false)
	if _, _, err = s.Suspend(ctx, "operator", execProject, c.MachineID, "no-source-capability"); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("unqualified source admitted", err)
	}
	setSource(true)
	setQualification(false)
	if _, _, err = s.Suspend(ctx, "operator", execProject, c.MachineID, "no-node-capability"); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("unqualified node admitted", err)
	}
	setQualification(true)
	r, _, err := s.Suspend(ctx, "operator", execProject, c.MachineID, "qualified-network")
	if err != nil {
		t.Fatal(err)
	}
	setSource(false)
	if _, err = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("source drift authorized", err)
	}
	setSource(true)
	if _, err = s.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256()); err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("e", 64)
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: r.Discovery, RequestSHA256: r.Discovery.SHA256(), ProfileSHA256: r.Discovery.Source.ProfileSHA256, GuestBootID: r.Discovery.Source.GuestBootID, ObservedAt: r.Discovery.IssuedAt, Compatibility: checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}}
	if _, _, err = s.CompleteCheckpointDiscovery(ctx, cert, d); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing network observation accepted", err)
	}
	d.Network = &checkpoint.NetworkSnapshot{AgentEpoch: strings.Repeat("d", 32), RebindSequence: 0, IfIndex: 2, Config: guestprotocol.NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5", MAC: "06:00:fc:00:01:02", GatewayMAC: "02:00:00:00:00:01"}}
	r, replay, err := s.CompleteCheckpointDiscovery(ctx, cert, d)
	if err != nil || replay || r.SuspendCommand == nil || !r.SuspendCommand.Network.Equal(d.Network) {
		t.Fatal("network metadata not bound", err)
	}
	raw, _ := json.Marshal(d)
	var decoded hostruntime.CheckpointDiscoveryResult
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, replay, err = s.CompleteCheckpointDiscovery(ctx, cert, decoded); err != nil || !replay {
		t.Fatal("semantic replay refused", err)
	}
	decoded.Network.RebindSequence++
	if _, _, err = s.CompleteCheckpointDiscovery(ctx, cert, decoded); !errors.Is(err, ErrConflict) {
		t.Fatal("changed network replay accepted", err)
	}
	setQualification(false)
	if _, err = s.AuthorizeSuspend(ctx, cert, r.ID, r.SuspendCommand.SHA256()); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("qualification drift authorized suspend", err)
	}
	setQualification(true)
	if _, err = s.AuthorizeSuspend(ctx, cert, r.ID, r.SuspendCommand.SHA256()); err != nil {
		t.Fatal(err)
	}
	var released bool
	if err = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&released); err != nil || released {
		t.Fatal("discovery released compute", err)
	}
	// Admit a resume from the exact accepted network checkpoint, then revoke only
	// rebind capability. Fresh execution authority must not inherit admission.
	sc := *r.SuspendCommand
	now := sc.IssuedAt.Add(time.Microsecond)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: r.ID, Source: sc.ManifestSource(), Compatibility: sc.Compatibility, Resources: sc.Resources, Network: sc.Network, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: sc.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	if _, _, err = s.CompleteSuspend(ctx, cert, result); err != nil {
		t.Fatal("complete network suspend", err)
	}
	setQualification(false)
	if _, _, err = s.Resume(ctx, "operator", execProject, c.MachineID, "network-resume"); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("resume admission ignored missing capability", err)
	}
	setQualification(true)
	resumed, _, err := s.Resume(ctx, "operator", execProject, c.MachineID, "network-resume")
	if err != nil || resumed.ResumeCommand == nil {
		t.Fatal("resume admission", err)
	}
	setQualification(false)
	if _, err = s.AuthorizeResume(ctx, cert, r.ID, resumed.ResumeCommand.SHA256()); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("fresh resume authority ignored revoked capability", err)
	}
	setQualification(true)
	if _, err = s.AuthorizeResume(ctx, cert, r.ID, resumed.ResumeCommand.SHA256()); err != nil {
		t.Fatal("fresh resume authority", err)
	}

}
