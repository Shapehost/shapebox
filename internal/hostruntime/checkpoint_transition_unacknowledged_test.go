package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransitionUnacknowledgedExitAndCleanupPreserveActualHistory(t *testing.T) {
	m, resumed, owner := transitionExecutionOnDiskFixture(t, true)
	runtime := *owner.Runtime
	owner.Phase = "transition_claimed"
	owner.Revision--
	owner.Runtime = nil
	raw, _ := json.Marshal(owner)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", resumed.Command.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", resumed.Command.Identity.OperationID+".transition-resumed.json")); err != nil {
		t.Fatal(err)
	}
	prepared, err := readPersistentPrepared(m.p.Workspace, runtime.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	launched, err := readPersistentLaunched(m.p.Workspace, runtime.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	preparedSHA, _ := prepared.SHA256()
	now := time.Now().UTC()
	c := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: resumed.Command, ExpectedOwnership: owner, Kind: "dead_exit", Unacknowledged: &TransitionLaunchedIdentity{Runtime: runtime, PreparedSHA256: preparedSHA, LaunchedSHA256: snapshotHash(launched)}, IssuedAt: now}
	if !c.Valid() {
		t.Fatal("unacknowledged command")
	}
	authorizationPath := filepath.Join(m.p.Workspace, "persistent-checkpoints", runtime.OperationID+".transition-execution.json")
	authorizationRaw, err := readJournalMode(authorizationPath, true)
	if err != nil {
		t.Fatal(err)
	}
	var authorization TransitionExecutionAuthorization
	if decode(authorizationRaw, &authorization) != nil {
		t.Fatal("authorization decode")
	}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	g := authorization.Grant.Payload
	authorization.Grant, err = signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, authorization.Execution.SHA256(), c.Resume.Evidence.NodeID, c.Resume.Identity.NodeGenerationSHA256, runtime.OperationID, g.IssuedAt, g.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	authorizationRaw, _ = json.Marshal(authorization)
	if err = os.WriteFile(authorizationPath, authorizationRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifyTransitionUnacknowledgedAuthority(m.p.Workspace, c, signer.PublicKey()); err != nil {
		t.Fatal("expired exact authority", err)
	}
	if err = verifyTransitionUnacknowledgedAuthority(m.p.Workspace, c, ""); err == nil {
		t.Fatal("missing trusted key accepted")
	}
	changed := c
	changed.Resume.IssuedAt = changed.Resume.IssuedAt.Add(time.Nanosecond)
	if err = verifyTransitionUnacknowledgedAuthority(m.p.Workspace, changed, signer.PublicKey()); err == nil {
		t.Fatal("changed command accepted")
	}
	prep := TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: transitionDeadInventory(c, prepared, launched), PreparedAt: now, ExpiresAt: now.Add(time.Minute)}
	e := TransitionTerminalExecution{Command: c, Preparation: prep}
	check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
	result, err := m.executeTransitionDeadLocked(context.Background(), e, check, check)
	if err != nil || !result.ValidFor(c) || result.Exit == nil || result.Exit.Runtime != runtime {
		t.Fatal("actual unacknowledged exit", err)
	}
	graph, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	actual := graph.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
	if actual.Runtime != nil || actual.ResumeExit == nil || actual.Phase != "transition_exited" || len(graph.transitionResumed) != 0 {
		t.Fatal("invented running history")
	}
	refs, complete := checkpointOwnerDisposalRefs(graph, actual.PriorOwnership)
	if !complete {
		t.Fatal("missing prior disposal")
	}
	source := c.Resume.Manifest.Source
	cleanup := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("b", 32), NodeGenerationSHA256: c.Resume.Identity.NodeGenerationSHA256, MachineID: source.MachineID, NodeID: source.NodeID, StartOperationID: source.StartOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256}}, Transitions: []TransitionCleanupEdge{{Resume: c.Resume, Ownership: actual, Terminal: &result}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !cleanup.Valid() || !transitionCleanupMatches(cleanup, profileHash(m.p), graph) {
		t.Fatal("unacknowledged full cleanup refused")
	}
	removed, err := m.CleanupTransitionCheckpoint(context.Background(), cleanup)
	if err != nil || !removed.ValidFor(cleanup) {
		t.Fatal("physical cleanup", err)
	}
}
