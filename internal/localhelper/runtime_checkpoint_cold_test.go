package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type coldHelperFake struct {
	runtimeFake
	calls int
}

// ColdRecoverCheckpointReceipt serves the handler; this fake's receipts are always fresh.
func (f *coldHelperFake) ColdRecoverCheckpointReceipt(ctx context.Context, c hostruntime.CheckpointColdRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdRecoveryResult], error) {
	r, e := f.ColdRecoverCheckpoint(ctx, c)
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointColdRecoveryResult]{Result: r}, e
}
func (f *coldHelperFake) ColdRecoverCheckpoint(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, error) {
	f.calls++
	return hostruntime.CheckpointColdRecoveryResult{}, hostruntime.ErrRecoveryRequired
}
func (f *coldHelperFake) LookupCheckpointColdRecovery(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointColdRecoveryResult{}, false, nil
}
func TestCheckpointColdHelperCurrentAuthorityBeforeEffects(t *testing.T) {
	for _, kind := range []string{"valid", "scope", "oldgeneration", "expired", "changedcommand", "lookup_foreign"} {
		t.Run(kind, func(t *testing.T) {
			_, a := helperPrelaunchFixture()
			r := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
			observation := runtimeObservation()
			src := a.Resume.Manifest.Source
			art := observation.Generation.Artifacts
			art.Firecracker = src.FirecrackerSHA256
			art.Jailer = src.JailerSHA256
			art.Kernel = src.KernelSHA256
			art.RootFS = src.RootFSSHA256
			art.DataDisk = src.DataDiskSHA256
			art.Initrd = src.InitrdSHA256
			raw, _ := json.Marshal(observation.Generation)
			sum := sha256.Sum256(raw)
			observation.SHA256 = hex.EncodeToString(sum[:])
			c := hostruntime.CheckpointColdRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("1", 64), Abort: r, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: observation.SHA256}, IssuedAt: r.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
			if !c.Valid() || !observation.Valid() {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointColdRecoveryScope
			if kind == "scope" {
				scope = executiongrant.CheckpointResumeScope
			}
			now := time.Now().UTC()
			if kind == "expired" {
				now = now.Add(-time.Minute)
			}
			generation := c.Identity.NodeGenerationSHA256
			if kind == "oldgeneration" {
				generation = a.Resume.Identity.NodeGenerationSHA256
			}
			grant, e := signer.SignCheckpoint(scope, c.SHA256(), src.NodeID, generation, c.Identity.OperationID, now, now.Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			if kind == "changedcommand" {
				c.Identity.OperationID = strings.Repeat("4", 32)
			}
			fake := &coldHelperFake{}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
			action := "cold"
			if kind == "lookup_foreign" {
				action = "cold-lookup"
				h.trust.NodeID = "other"
			}
			raw, _ = json.Marshal(checkpointColdRequest{c, grant})
			req := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if kind == "valid" {
				if fake.calls != 1 || rec.Code != 409 {
					t.Fatal("valid authority did not reach bounded backend", rec.Code, fake.calls)
				}
			} else if fake.calls != 0 || rec.Code != 403 {
				t.Fatal("invalid authority reached backend", rec.Code, fake.calls)
			}
		})
	}
}
