package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"path/filepath"
	"strings"
	"testing"
)

type transitionTerminalBackend struct {
	forbiddenCheckpointBackend
	runtime                 checkpoint.RuntimeIdentity
	stops, exits, shutdowns int
}

func (b *transitionTerminalBackend) Stop() error { b.stops++; return nil }
func (b *transitionTerminalBackend) CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error) {
	return b.runtime, nil
}
func (b *transitionTerminalBackend) CheckpointExit(context.Context) (checkpoint.RuntimeIdentity, error) {
	b.exits++
	return b.runtime, nil
}
func (b *transitionTerminalBackend) Shutdown(_ context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	b.shutdowns++
	q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: e.StopOperationID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID, AgentEpoch: strings.Repeat("e", 32)}
	e.AgentEpoch = q.AgentEpoch
	e.RequestSHA256 = q.SHA256()
	if err := record("request", e); err != nil {
		return e, err
	}
	e.GuestAccepted = true
	e.GuestDrained = true
	e.GuestSynced = true
	e.ProcessExited = true
	zero := 0
	e.ExitCode = &zero
	e.Outcome = "guest_shutdown_observed"
	return e, nil
}
func TestTransitionGracefulStopBindsExactRuntimeAndReplays(t *testing.T) {
	m, r, _ := transitionExecutionOnDiskFixture(t)
	backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
	m.session = backend
	m.active = r.Status
	stop := strings.Repeat("e", 32)
	result, err := m.stopCheckpointAuthorizedLocked(context.Background(), r.Command.Identity.OperationID, r.Command.SHA256(), stop)
	if err != nil || !transitionStoppedMatches(result, r) || backend.shutdowns != 1 || m.session != nil {
		t.Fatal("stop", err)
	}
	replay, err := m.stopCheckpointAuthorizedLocked(context.Background(), r.Command.Identity.OperationID, r.Command.SHA256(), stop)
	if err != nil || snapshotHash(replay) != snapshotHash(result) || backend.shutdowns != 1 {
		t.Fatal("stop replay", err)
	}
	if _, err = m.stopCheckpointAuthorizedLocked(context.Background(), r.Command.Identity.OperationID, r.Command.SHA256(), strings.Repeat("1", 32)); err == nil {
		t.Fatal("different stop accepted")
	}
}
func TestTransitionServiceShutdownRecordsTypedExitOnly(t *testing.T) {
	m, r, _ := transitionExecutionOnDiskFixture(t)
	backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
	m.session = backend
	m.active = r.Status
	handled, err := m.stopCheckpointLocked()
	if err != nil || !handled || backend.exits != 1 || m.session != nil || m.active.State != "checkpoint_exited" {
		t.Fatal("service shutdown", handled, err)
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner, found, err := store.LookupTransitionOwnership(context.Background(), r.Command.Manifest.CheckpointID, r.Command.ManifestSHA256)
	if err != nil || !found || owner.Phase != "transition_exited" || owner.ResumeExit == nil || owner.ResumeExit.Runtime != r.Runtime {
		t.Fatal("typed exit missing", err)
	}
	graph, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || len(graph.stopped) != 0 || !graph.active {
		t.Fatal("service exit fabricated graceful stop or released debt", err)
	}
}
