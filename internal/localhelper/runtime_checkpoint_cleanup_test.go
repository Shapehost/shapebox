package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type checkpointCleanupFake struct {
	runtimeFake
	calls int
}

func (f *checkpointCleanupFake) CleanupCheckpoint(_ context.Context, c hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, error) {
	f.calls++
	now := time.Now().UTC()
	return hostruntime.CheckpointCleanupResult{Version: 1, Command: c, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}, nil
}
func (f *checkpointCleanupFake) LookupCheckpointCleanup(_ context.Context, c hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointCleanupResult{}, false, nil
}
func TestCheckpointCleanupRequiresExactDedicatedAuthority(t *testing.T) {
	for _, scenario := range []string{"valid", "scope", "node", "generation", "pin", "expired", "unknown", "query", "lookup"} {
		t.Run(scenario, func(t *testing.T) {
			c := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("c", 64), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), DiskOwnerOperationID: strings.Repeat("f", 32), ProfileSHA256: strings.Repeat("a", 64), Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: strings.Repeat("1", 32), ManifestSHA256: strings.Repeat("2", 64)}}}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			now := time.Now().UTC()
			if scenario == "expired" {
				now = now.Add(-time.Minute)
			}
			scope := executiongrant.CheckpointCleanupScope
			if scenario == "scope" {
				scope = executiongrant.CheckpointSuspendScope
			}
			grant, e := signer.SignCheckpoint(scope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, now.Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "node":
				c.NodeID = "node-b"
			case "generation":
				c.NodeGenerationSHA256 = strings.Repeat("d", 64)
			case "pin":
				c.Checkpoints[0].ManifestSHA256 = strings.Repeat("3", 64)
			}
			body, _ := json.Marshal(RuntimeCheckpointCleanupRequest{Command: c, Grant: grant})
			path := checkpointPrefix + "cleanup"
			if scenario == "unknown" {
				body = append(body[:len(body)-1], []byte(",\"unknown\":true}")...)
			}
			if scenario == "query" {
				path += "?extra=1"
			}
			if scenario == "lookup" {
				body, _ = json.Marshal(c)
				path = checkpointPrefix + "cleanup-lookup"
			}
			f := &checkpointCleanupFake{}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("cleanup must survive generation drift")
				return hostruntime.GenerationObservation{}, nil
			}}
			r := httptest.NewRequest("POST", path, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			valid := scenario == "valid" || scenario == "lookup"
			if (w.Code == 200) != valid || f.calls != map[bool]int{true: 1, false: 0}[valid] {
				t.Fatalf("code=%d calls=%d body=%s", w.Code, f.calls, w.Body.String())
			}
		})
	}
}
