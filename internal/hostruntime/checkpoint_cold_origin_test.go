package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func coldOriginFixture() (CheckpointColdOrigin, CheckpointColdRecoveryResult, CheckpointCleanupResult) {
	c, r := coldRecoveryFixture()
	c.MachineCommandSHA256 = strings.Repeat("9", 64)
	r.Command = c
	r.Status.CommandSHA256 = c.SHA256()
	r.Runtime.CommandSHA256 = c.SHA256()
	s := c.Abort.Command.Resume.Manifest.Source
	q := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("b", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: c.Identity.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Abort: &c.Abort, Cold: &r, Checkpoints: []CheckpointPin{{c.Abort.Command.Resume.Manifest.CheckpointID, c.Abort.Command.Resume.ManifestSHA256}}}
	at := r.CompletedAt.Add(time.Second)
	cleanup := CheckpointCleanupResult{Version: 1, Command: q, CompletedAt: at, ArtifactsRemoved: true, Deleted: DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: q.StartOperationID, CommandSHA256: q.StartCommandSHA256, DeleteOperationID: q.OperationID, ProfileSHA256: q.ProfileSHA256, DeletedAt: at, RuntimeStopped: true, DisksRemoved: true}}
	a := CheckpointColdOrigin{1, c.Identity.OperationID, c.SHA256(), c.MachineCommandSHA256, snapshotHash(r), c.Identity.MachineGeneration, r.Status.ProfileSHA256, s.DiskOwnerOperationID, q.OperationID, snapshotHash(cleanup)}
	return a, r, cleanup
}
func TestCheckpointColdOriginExactReceiptBinding(t *testing.T) {
	a, r, cleanup := coldOriginFixture()
	if !a.ValidFor(r, cleanup) || a.SHA256() == "" {
		t.Fatal("fixture")
	}
	for name, edit := range map[string]func(*CheckpointColdOrigin){
		"coldhash":   func(a *CheckpointColdOrigin) { a.ColdCommandSHA256 = strings.Repeat("1", 64) },
		"outerhash":  func(a *CheckpointColdOrigin) { a.ColdMachineCommandSHA256 = strings.Repeat("1", 64) },
		"result":     func(a *CheckpointColdOrigin) { a.ColdResultSHA256 = strings.Repeat("1", 64) },
		"collection": func(a *CheckpointColdOrigin) { a.SourceCleanupSHA256 = strings.Repeat("1", 64) },
		"generation": func(a *CheckpointColdOrigin) { a.ColdGeneration++ },
		"owner":      func(a *CheckpointColdOrigin) { a.ColdOperationID = strings.Repeat("1", 32) },
		"profile":    func(a *CheckpointColdOrigin) { a.TargetProfileSHA256 = strings.Repeat("1", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			edit(&b)
			if b.ValidFor(r, cleanup) {
				t.Fatal("substitution accepted")
			}
			if b.SHA256() == a.SHA256() {
				t.Fatal("hash unbound")
			}
		})
	}
	bad := cleanup
	bad.ArtifactsRemoved = false
	if a.ValidFor(r, bad) {
		t.Fatal("uncollected source accepted")
	}
	bad = cleanup
	bad.CompletedAt = r.CompletedAt.Add(-time.Second)
	if a.ValidFor(r, bad) {
		t.Fatal("early collection accepted")
	}
}
func TestCheckpointColdOriginRestartBindingAndLegacyEncoding(t *testing.T) {
	a, _, _ := coldOriginFixture()
	s := RestartSpec{OperationID: strings.Repeat("2", 32), CommandSHA256: strings.Repeat("3", 64), PreviousOperationID: a.ColdOperationID, PreviousCommandSHA256: a.ColdCommandSHA256, DiskOwnerOperationID: a.ColdOperationID, Generation: a.ColdGeneration + 1, ColdOrigin: &a}
	if !s.valid() {
		t.Fatal("restart")
	}
	s.Generation = a.ColdGeneration
	if s.valid() {
		t.Fatal("generation rollback")
	}
	s.Generation++
	s.DiskOwnerOperationID = a.SourceDiskOwnerOperationID
	if s.valid() {
		t.Fatal("old source owner")
	}
	s.ColdOrigin = nil
	b, e := json.Marshal(s)
	if e != nil || strings.Contains(string(b), "cold_origin") {
		t.Fatal("legacy encoding changed")
	}
}
