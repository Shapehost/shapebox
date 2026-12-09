package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type coldContainedRecovererFake struct {
	runtimeFake
	calls int
	bad   bool
}

// RecoverCheckpointColdContainedReceipt serves the handler; this fake's receipts are always fresh.
func (f *coldContainedRecovererFake) RecoverCheckpointColdContainedReceipt(ctx context.Context, c hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdContainedRecoveryResult], error) {
	r, e := f.RecoverCheckpointColdContained(ctx, c)
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointColdContainedRecoveryResult]{Result: r}, e
}
func (f *coldContainedRecovererFake) RecoverCheckpointColdContained(_ context.Context, c hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.CheckpointColdContainedRecoveryResult, error) {
	f.calls++
	r := hostruntime.CheckpointColdContainedRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetProfileSHA256: strings.Repeat("a", 64), PreparedSHA256: strings.Repeat("b", 64), ContainmentSHA256: strings.Repeat("c", 64), HostBootID: c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 1, StartTicks: 1}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, HelperExited: true, KillIssued: true, KillRequestedAt: c.IssuedAt, DrainedAt: time.Now().UTC(), ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.KillIssued = false
	}
	return r, nil
}
func (f *coldContainedRecovererFake) LookupCheckpointColdContainedRecovery(ctx context.Context, c hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.CheckpointColdContainedRecoveryResult, bool, error) {
	r, e := f.RecoverCheckpointColdContained(ctx, c)
	return r, true, e
}
func TestCheckpointColdContainedRecoveryDedicatedCleanupAuthority(t *testing.T) {
	for _, kind := range []string{"valid", "scope", "expired", "changed", "badresult", "lookup", "badlookup", "foreignlookup"} {
		t.Run(kind, func(t *testing.T) {
			_, a := helperPrelaunchFixture()
			abort := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
			cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: strings.Repeat("4", 64)}, IssuedAt: abort.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
			c := hostruntime.CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt, TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
			if !c.Valid() {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointColdContainedRecoveryScope
			if kind == "scope" {
				scope = executiongrant.CheckpointColdRecoveryScope
			}
			now := time.Now().UTC()
			if kind == "expired" {
				now = now.Add(-time.Minute)
			}
			grant, e := signer.SignCheckpoint(scope, c.SHA256(), a.Resume.Manifest.Source.NodeID, cold.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			if kind == "changed" {
				c.OperationID = strings.Repeat("6", 32)
			}
			fake := &coldContainedRecovererFake{bad: kind == "badresult" || kind == "badlookup"}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: a.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("cleanup required fresh launch qualification")
				return hostruntime.GenerationObservation{}, nil
			}}
			action := "cold-contained-recovery"
			if kind == "lookup" || kind == "badlookup" {
				action = "cold-contained-recovery-lookup"
				grant = executiongrant.Grant{}
			}
			if kind == "foreignlookup" {
				action = "cold-contained-recovery-lookup"
				h.trust.NodeID = "foreign"
			}
			raw, _ := json.Marshal(checkpointColdContainedRecoveryRequest{c, grant})
			req := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if kind == "valid" || kind == "lookup" {
				if out.Code != 200 || fake.calls != 1 {
					t.Fatal(out.Code, fake.calls)
				}
			} else if kind == "badresult" || kind == "badlookup" {
				if out.Code != 409 || fake.calls != 1 {
					t.Fatal(out.Code, fake.calls)
				}
			} else if out.Code != 403 || fake.calls != 0 {
				t.Fatal("authority bypass", out.Code, fake.calls)
			}
		})
	}
}
