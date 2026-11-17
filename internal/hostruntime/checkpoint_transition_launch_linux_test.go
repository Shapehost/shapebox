//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

type transitionLaunchTestBackend struct {
	forbiddenCheckpointBackend
	evidence Evidence
	runtime  checkpoint.RuntimeIdentity
}

func (b *transitionLaunchTestBackend) Inspect(context.Context) (Evidence, error) {
	return b.evidence, nil
}
func (b *transitionLaunchTestBackend) CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error) {
	return b.runtime, nil
}

func TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution(t *testing.T) {
	m, old, _ := transitionExecutionOnDiskFixture(t, true)
	c := old.Command
	preparedPath := filepath.Join(m.p.Workspace, "persistent-ownership", c.Identity.OperationID+".prepared.json")
	launchedPath := filepath.Join(m.p.Workspace, "persistent-ownership", c.Identity.OperationID+".launched.json")
	preparedRaw, err := os.ReadFile(preparedPath)
	if err != nil {
		t.Fatal(err)
	}
	launchedRaw, err := os.ReadFile(launchedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(preparedPath); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(launchedPath); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c.PriorOwnership)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	for _, suffix := range []string{".transition-resume-intent.json", ".transition-resumed.json", ".transition-execution.json"} {
		if err := os.Remove(filepath.Join(dir, c.Identity.OperationID+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	pins, err := pinTransitionPayload(context.Background(), m.p.Workspace, c.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer pins.Close()
	now := time.Now().UTC()
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), SourceProvenanceSHA256: c.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: c.Evidence.Target.Root.hash(), CurrentLaneSHA256: c.Evidence.Target.Qualification.hash(), PayloadInventorySHA256: pins.InventorySHA256(), PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	if !authorization.ValidAt(signer.PublicKey(), now) {
		t.Fatal("invalid current authorization")
	}
	baseline, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, c.Identity.OperationID+".transition-execution.json", authorization); err != nil {
		t.Fatal(err)
	}
	pending, err := readCheckpointAccountingProjection(context.Background(), m.p)
	budget := c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64
	if err != nil || !pending.active || pending.diskMiB != baseline.diskMiB+budget {
		t.Fatal("authorization-only debt", err, pending.diskMiB, baseline.diskMiB, budget)
	}
	if _, err = readCheckpointProjection(context.Background(), m.p); err == nil {
		t.Fatal("legacy consumer accepted typed authorization")
	}
	if checkpointRoutePending(fleetEntry{OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), Owner: c.Manifest.Source.DiskOwnerOperationID}, pending) {
		t.Fatal("authorization debt double-counted by alias")
	}
	verify := func(claimed bool) error {
		if !authorization.ValidAt(signer.PublicKey(), time.Now().UTC()) {
			return ErrRecoveryRequired
		}
		err := transitionLaunchSourceFence(context.Background(), m.p, c, claimed)
		if err != nil {
			t.Log("source fence", claimed, err)
		}
		return err
	}
	starts := 0
	start := func(ctx context.Context, p Profile, command TransitionResumeCommand, payload *transitionPayloadPins, guard func(context.Context) error) (persistentBackend, error) {
		// Mirror the real durable boundary: prepared resources exist before the
		// immediate guard, while no launched process journal may exist yet.
		if err := os.WriteFile(preparedPath, preparedRaw, 0600); err != nil {
			return nil, err
		}
		if _, err := os.Stat(launchedPath); !os.IsNotExist(err) {
			t.Fatal("launch journal existed before start", err)
		}
		if err := guard(ctx); err != nil {
			return nil, err
		}
		if err := os.WriteFile(launchedPath, launchedRaw, 0600); err != nil {
			return nil, err
		}
		starts++
		return &transitionLaunchTestBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, evidence: old.Status.Evidence, runtime: old.Runtime}, nil
	}
	if _, err = m.executeTransitionResumeLocked(context.Background(), authorization, pins, func(bool) error { return context.Canceled }, start); err == nil || starts != 0 {
		t.Fatal("refusal started child", err, starts)
	}
	result, err := m.executeTransitionResumeLocked(context.Background(), authorization, pins, verify, start)
	if err != nil || !result.ValidForExecution(e) {
		t.Fatal("typed launch core", err, "starts", starts, "valid", result.ValidForExecution(e), "result", result.Version)
	}
	if starts != 1 {
		t.Fatal("backend starts", starts)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || g.transitionResumed[c.Identity.OperationID].SHA256() != result.SHA256() || g.transitionOwners[c.Manifest.Source.SuspendOperationID].Phase != "transition_running" {
		t.Fatal("typed durable result", err)
	}
	if _, err = m.executeTransitionResumeLocked(context.Background(), authorization, pins, verify, start); err == nil || starts != 1 {
		t.Fatal("replay started backend", err, starts)
	}
}
