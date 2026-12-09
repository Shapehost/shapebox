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

type coldDisposerFake struct {
	runtimeFake
	calls int
	bad   bool
}

// DisposeCheckpointColdReceipt serves the handler; this fake's receipts are always fresh.
func (f *coldDisposerFake) DisposeCheckpointColdReceipt(ctx context.Context, c hostruntime.CheckpointColdDisposalCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdDisposalResult], error) {
	r, e := f.DisposeCheckpointCold(ctx, c)
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointColdDisposalResult]{Result: r}, e
}
func (f *coldDisposerFake) DisposeCheckpointCold(_ context.Context, c hostruntime.CheckpointColdDisposalCommand) (hostruntime.CheckpointColdDisposalResult, error) {
	f.calls++
	r := hostruntime.CheckpointColdDisposalResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.NoLaunchVerified = false
	}
	return r, nil
}
func (f *coldDisposerFake) LookupCheckpointColdDisposal(context.Context, hostruntime.CheckpointColdDisposalCommand) (hostruntime.CheckpointColdDisposalResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointColdDisposalResult{}, false, nil
}
func TestCheckpointColdDisposalDedicatedCleanupAuthority(t *testing.T) {
	for _, kind := range []string{"valid", "scope", "expired", "changed", "badresult", "foreignlookup"} {
		t.Run(kind, func(t *testing.T) {
			_, a := helperPrelaunchFixture()
			abort := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
			cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: strings.Repeat("4", 64)}, IssuedAt: abort.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
			c := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt}
			if !c.Valid() {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointColdDisposalScope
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
			fake := &coldDisposerFake{bad: kind == "badresult"}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: a.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("cleanup required fresh launch qualification")
				return hostruntime.GenerationObservation{}, nil
			}}
			action := "cold-disposal"
			if kind == "foreignlookup" {
				action = "cold-disposal-lookup"
				h.trust.NodeID = "foreign"
			}
			raw, _ := json.Marshal(checkpointColdDisposalRequest{c, grant})
			req := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if kind == "valid" {
				if out.Code != 200 || fake.calls != 1 {
					t.Fatal(out.Code, fake.calls)
				}
			} else if kind == "badresult" {
				if out.Code != 409 || fake.calls != 1 {
					t.Fatal(out.Code, fake.calls)
				}
			} else if out.Code != 403 || fake.calls != 0 {
				t.Fatal("authority bypass", out.Code, fake.calls)
			}
		})
	}
}
