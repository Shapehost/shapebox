package hostruntime

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTeardownTerminalBindsDeletionHead(t *testing.T) {
	st := stoppedObservation(observationFixture())
	head, owner := st.OperationID, strings.Repeat("3", 32)
	d := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: head, CommandSHA256: st.CommandSHA256, DeleteOperationID: strings.Repeat("4", 32), ProfileSHA256: st.ProfileSHA256, DeletedAt: *st.StoppedAt, RuntimeStopped: true, DisksRemoved: true}
	for _, id := range []string{owner, head} {
		got, err := ordinaryTerminal(id, head, st, d)
		want := TeardownTerminal{OwnerOperationID: id, HeadOperationID: head, OrdinaryCommandSHA256: st.CommandSHA256, StopSHA256: snapshotHash(st), DeleteSHA256: snapshotHash(d)}
		if err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	for name, change := range map[string]func(*DeleteReceipt){
		"wrong head":       func(x *DeleteReceipt) { x.OriginalOperationID = owner },
		"wrong command":    func(x *DeleteReceipt) { x.CommandSHA256 = st.ProfileSHA256 },
		"wrong profile":    func(x *DeleteReceipt) { x.ProfileSHA256 = st.CommandSHA256 },
		"reused operation": func(x *DeleteReceipt) { x.DeleteOperationID = owner },
		"before stop":      func(x *DeleteReceipt) { x.DeletedAt = x.DeletedAt.Add(-time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := d
			change(&bad)
			if got, err := ordinaryTerminal(owner, head, st, bad); got != (TeardownTerminal{}) || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestTeardownTerminalBindsWarmResume(t *testing.T) {
	_, m, r := checkpointCommandFixture()
	src := m.Source
	r.ProfileSHA256 = src.ProfileSHA256
	running := observationFixture()
	running.OperationID, running.CommandSHA256, running.ProfileSHA256 = r.Identity.OperationID, r.SHA256(), r.ProfileSHA256
	running.RuntimeProfile, running.RuntimeProfileSHA256 = &m.Resources, m.Resources.SHA256()
	running.StartedAt = r.IssuedAt
	resumed := ResumeResult{Version: 1, Command: r, Status: running, Runtime: checkpointRuntimeFixture(running.OperationID, running.CommandSHA256, m.Compatibility.HostBootID), CompletedAt: running.StartedAt.Add(time.Second)}
	st := stoppedObservation(running)
	shutdown := shutdownTestEvidence(st)
	st.Shutdown = &shutdown
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), MachineID: src.MachineID, NodeID: src.NodeID, NodeGenerationSHA256: src.NodeGenerationSHA256, StartOperationID: st.OperationID, StartCommandSHA256: st.CommandSHA256, DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{m.CheckpointID, m.SHA256()}}}
	d := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: st.OperationID, CommandSHA256: st.CommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: st.ProfileSHA256, DeletedAt: *st.StoppedAt, RuntimeStopped: true, DisksRemoved: true}
	z := CheckpointCleanupResult{Version: 1, Command: c, Deleted: d, CompletedAt: d.DeletedAt, ArtifactsRemoved: true}
	owner := src.DiskOwnerOperationID
	got, err := warmTerminal(owner, resumed, st, z)
	if err != nil || got.ProjectID != src.ProjectID || got.MachineID != src.MachineID || got.NodeID != src.NodeID || got.GenerationSHA256 != src.NodeGenerationSHA256 || got.OwnerOperationID != owner || got.HeadOperationID != st.OperationID || got.StopSHA256 != snapshotHash(st) || got.DeleteSHA256 != snapshotHash(z) {
		t.Fatal(got, err)
	}
	for name, change := range map[string]func(*CheckpointCleanupResult){
		"machine":    func(x *CheckpointCleanupResult) { x.Command.MachineID = strings.Repeat("9", 32) },
		"node":       func(x *CheckpointCleanupResult) { x.Command.NodeID = "other" },
		"generation": func(x *CheckpointCleanupResult) { x.Command.NodeGenerationSHA256 = strings.Repeat("0", 64) },
		"manifest": func(x *CheckpointCleanupResult) {
			x.Command.Checkpoints = []CheckpointPin{{m.CheckpointID, strings.Repeat("1", 64)}}
		},
		"start": func(x *CheckpointCleanupResult) {
			x.Command.StartOperationID = owner
			x.Deleted.OriginalOperationID = owner
		},
		"before stop": func(x *CheckpointCleanupResult) { x.Deleted.DeletedAt = x.Deleted.DeletedAt.Add(-time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := z
			change(&bad)
			if !bad.ValidFor(bad.Command) {
				t.Fatal("mutation must remain self-consistent")
			}
			if got, err := warmTerminal(owner, resumed, st, bad); got != (TeardownTerminal{}) || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal(got, err)
			}
		})
	}
}
