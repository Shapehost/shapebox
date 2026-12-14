package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// checkpointStoppedReplayFixture is a checkpoint-owned workspace whose
// resumed runtime already completed its checkpoint stop: an authorized stop
// with stopID replays the stopped status through the checkpoint stop path
// only (the ordinary path has no history for it).
func checkpointStoppedReplayFixture(t *testing.T) (*PersistentManager, PersistentStatus, string) {
	t.Helper()
	return checkpointStoppedFixture(t, checkpointFixtureOptions{}, nil)
}

func checkpointStoppedFixture(t *testing.T, opts checkpointFixtureOptions, shutdown func(PersistentStatus, string) *ShutdownEvidence) (*PersistentManager, PersistentStatus, string) {
	t.Helper()
	p, s, c, put := checkpointProjectionFixtureWith(t, opts)
	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	runtime := checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
	resumed := ResumeResult{Version: 1, Command: c, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !resumed.ValidFor(c) {
		t.Fatal("invalid resumed fixture")
	}
	exited := resumed.CompletedAt.Add(time.Second)
	proof := checkpoint.ExitProof{Runtime: runtime, ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: exited}
	identity := c.ResumeIdentity()
	put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 4, Phase: "resume_exited", SourceExit: &s.SourceExit, Resume: &identity, Runtime: &runtime, ResumeExit: &proof})
	stopID := strings.Repeat("9", 32)
	status.State = "stopped"
	status.StoppedAt = &exited
	status.Evidence.CleanupVerified = true
	status.Shutdown = &ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: status.OperationID, StartCommandSHA256: status.CommandSHA256, GuestBootID: status.GuestBootID, ProcessExited: true, Outcome: "unconfirmed_exit"}
	if shutdown != nil {
		status.Shutdown = shutdown(status, stopID)
	}
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, value := range map[string]any{c.Identity.OperationID + ".resume-intent.json": c, c.Identity.OperationID + ".resumed.json": resumed, c.Identity.OperationID + ".resume-exited.json": proof, c.Identity.OperationID + ".checkpoint-stop-intent.json": checkpointStopIntent{Version: 1, StopOperationID: stopID, Runtime: runtime}, c.Identity.OperationID + ".checkpoint-stopped.json": status} {
		if e := writeExclusive(dir, name, value); e != nil {
			t.Fatal(e)
		}
	}
	return &PersistentManager{ctx: context.Background(), p: p}, status, stopID
}

func TestCheckpointAuthorizedStopReplaysExactDedicatedProof(t *testing.T) {
	m, status, stopID := checkpointStoppedReplayFixture(t)
	p := m.p
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	got, e := m.StopAuthorized(context.Background(), status.OperationID, status.CommandSHA256, stopID)
	if e != nil || got.State != "stopped" || got.Shutdown.StopOperationID != stopID {
		t.Fatal("exact stopped replay", e)
	}
	if _, e = m.StopAuthorized(context.Background(), status.OperationID, status.CommandSHA256, strings.Repeat("8", 32)); e == nil {
		t.Fatal("different stop accepted")
	}
	if _, e = os.Stat(filepath.Join(p.Workspace, "persistent")); !os.IsNotExist(e) {
		t.Fatal("checkpoint stop fabricated cold history", e)
	}
	if e = os.Remove(filepath.Join(dir, status.OperationID+".resume-exited.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = m.StopAuthorized(context.Background(), status.OperationID, status.CommandSHA256, stopID); e == nil {
		t.Fatal("stopped receipt without exact exit accepted")
	}
}
