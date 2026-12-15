package hostruntime

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Use the SQL commands with synthetic zero-filled checkpoint artifacts and
// simulated guest observations. The checkpoint store records each transition.
func jointWarmSource(t *testing.T, q RecoveryInventoryRequest, m *PersistentManager, prepared PersistentOwnership, add func(string, string, uint32, string, time.Time) PersistentOwnership, send, receive func(any)) CheckpointPin {
	t.Helper()
	owner, p, st := q.Owners[0], q.FleetProfile, m.active
	if !st.ValidObservation() || st.State != "running" || st.GuestBootID == "" || st.OperationID != owner.OwnerOperationID || st.CommandSHA256 != prepared.CommandSHA256 {
		t.Fatal("invalid checkpoint source")
	}
	send(st)
	var d CheckpointDiscovery
	receive(&d)
	s := d.Source
	if !d.Valid() || d.ColdOrigin != nil || s.Generation != 1 || s.ProjectID != owner.ProjectID || s.MachineID != owner.MachineID || s.NodeID != q.NodeID || s.NodeGenerationSHA256 != q.OldGeneration.SHA256() ||
		s.DiskOwnerOperationID != owner.OwnerOperationID || s.StartOperationID != st.OperationID || s.StartCommandSHA256 != st.CommandSHA256 || s.ProfileSHA256 != st.ProfileSHA256 || s.GuestBootID != st.GuestBootID || s.NetworkMode != st.NetworkMode ||
		s.RuntimeProfileSHA256 != st.RuntimeProfileSHA256 || s.InitrdSHA256 != profileInitrdHash(p) || s.KernelSHA256 != p.Kernel.SHA256 || s.RootFSSHA256 != p.RootFS.SHA256 || s.DataDiskSHA256 != p.DataDisk.SHA256 || s.FirecrackerSHA256 != p.Firecracker.SHA256 || s.JailerSHA256 != p.Jailer.SHA256 {
		t.Fatal("discovery does not match local start")
	}
	var capture QualificationProvenance
	readInventoryRecord(t, filepath.Join(p.Workspace, "qualification-provenance", testID+".capture.json"), &capture)
	waitJointIssued(t, d.IssuedAt)
	observed := CheckpointDiscoveryResult{Version: 1, Discovery: d, RequestSHA256: d.SHA256(), Compatibility: capture.RootCompatibility, ProfileSHA256: st.ProfileSHA256, GuestBootID: st.GuestBootID, ObservedAt: time.Now().UTC()}
	if !capture.Valid() || !observed.ValidFor(d) {
		t.Fatal("invalid discovery observation")
	}
	send(observed)
	var c SuspendCommand
	receive(&c)
	if !c.Valid() || c.Source != s || c.Network != nil || c.ColdOrigin != nil || c.CheckpointID != d.CheckpointID || c.Compatibility != observed.Compatibility {
		t.Fatal("unexpected suspend")
	}
	waitJointIssued(t, c.IssuedAt)
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: c.CheckpointID, Source: c.ManifestSource(), Resources: c.Resources, Compatibility: c.Compatibility, CreatedAt: time.Now().UTC()}
	payload := publishInventoryCheckpoint(t, p.Workspace, "fleet/"+owner.OwnerOperationID+"/", &manifest, teardownDiskBytes)
	suspended := recordInventorySuspend(t, q, prepared, c, manifest, time.Now().UTC())
	send(suspended)
	var resume ResumeCommand
	receive(&resume)
	if !resume.Valid() || resume.Version != 1 || resume.ManifestSHA256 != manifest.SHA256() || resume.ProfileSHA256 != st.ProfileSHA256 || resume.Identity.MachineGeneration != 2 {
		t.Fatal("unexpected resume")
	}
	waitJointIssued(t, resume.IssuedAt)
	id := resume.Identity.OperationID
	add(owner.OwnerOperationID, id, m.p.UID, resume.SHA256(), resume.IssuedAt)
	target := resizeInventoryDisks(t, q, owner.OwnerOperationID, id, teardownDiskBytes)
	resumed := launchInventoryResume(t, q, resume, target, payload, time.Now().UTC(), time.Now().UTC())
	send(resumed)
	var stop struct{ OperationID string }
	receive(&stop)
	m.active = stopTeardownWarm(t, m.p.Workspace, suspended, resumed, stop.OperationID, time.Now().UTC())
	m.session = nil
	send(m.active)
	return CheckpointPin{CheckpointID: c.CheckpointID, ManifestSHA256: manifest.SHA256()}
}

func jointWarmDelete(t *testing.T, q RecoveryInventoryRequest, owner RecoveryOwnerClaim, st PersistentStatus, pin CheckpointPin, send, receive func(any)) {
	t.Helper()
	var c CheckpointCleanupCommand
	receive(&c)
	expected := CheckpointCleanupCommand{Version: 1, OperationID: c.OperationID, MachineID: owner.MachineID, NodeID: q.NodeID, NodeGenerationSHA256: q.OldGeneration.SHA256(), StartOperationID: st.OperationID, StartCommandSHA256: st.CommandSHA256, DiskOwnerOperationID: owner.OwnerOperationID, ProfileSHA256: st.ProfileSHA256, Checkpoints: []CheckpointPin{pin}}
	if !c.Valid() || c.SHA256() != expected.SHA256() {
		t.Fatal("unexpected checkpoint cleanup")
	}
	fleet := &PersistentFleet{ctx: t.Context(), p: q.FleetProfile, dir: filepath.Join(q.FleetProfile.Workspace, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	send(runCheckpointDelete(t, fleet, c))
}
