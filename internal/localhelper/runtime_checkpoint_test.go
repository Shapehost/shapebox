package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestCheckpointAuthorityFencesScopeGenerationAndArtifacts(t *testing.T) {
	for _, scenario := range []string{"valid", "scope", "hash", "node", "generation", "artifact", "shape", "expired", "mixed_payload", "generation_error"} {
		t.Run(scenario, func(t *testing.T) {
			observation := runtimeObservation()
			a := observation.Generation.Artifacts
			source := checkpoint.Source{NodeID: "node-a", NodeGenerationSHA256: observation.SHA256, FirecrackerSHA256: a.Firecracker, JailerSHA256: a.Jailer, KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, InitrdSHA256: a.Initrd}
			shape := observation.Generation.EffectiveRuntimeProfile()
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			hash, operation := strings.Repeat("a", 64), strings.Repeat("b", 32)
			now := time.Now().UTC()
			if scenario == "expired" {
				now = now.Add(-time.Minute)
			}
			scope := executiongrant.CheckpointSuspendScope
			if scenario == "scope" {
				scope = executiongrant.CheckpointResumeScope
			}
			grant, err := signer.SignCheckpoint(scope, hash, source.NodeID, source.NodeGenerationSHA256, operation, now, now.Add(20*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "hash":
				hash = strings.Repeat("c", 64)
			case "node":
				source.NodeID = "node-b"
			case "generation":
				source.NodeGenerationSHA256 = strings.Repeat("d", 64)
			case "artifact":
				source.KernelSHA256 = strings.Repeat("e", 64)
			case "shape":
				shape.PidsMax++
			case "mixed_payload":
				grant.Payload.Scope = executiongrant.CheckpointResumeScope
			}
			h := runtimeHandler{trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if scenario == "generation_error" {
					return hostruntime.GenerationObservation{}, context.Canceled
				}
				return observation, nil
			}}
			err = h.checkpointAuthority(context.Background(), grant, executiongrant.CheckpointSuspendScope, hash, operation, source, shape)
			if (err == nil) != (scenario == "valid") {
				t.Fatalf("authority result: %v", err)
			}
		})
	}
}
