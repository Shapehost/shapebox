package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stopRuntimeFake struct {
	runtimeFake
	calls                  int
	original, hash, stopID string
	owned                  hostruntime.PersistentStatus
}

func (f *stopRuntimeFake) Inspect(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.inspected = id
	return f.owned, nil
}
func (f *stopRuntimeFake) Stop(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.calls++
	f.original = id
	f.hash = f.owned.CommandSHA256
	return f.owned, nil
}
func TestRuntimeAuthorizedStopChecksAuthorityBeforeManager(t *testing.T) {
	for _, reason := range []string{"valid", "start-grant", "wrong-stop", "wrong-command", "wrong-node", "expired", "malformed", "unknown-field", "ownership"} {
		t.Run(reason, func(t *testing.T) {
			observed := runtimeObservation()
			artifacts, _ := json.Marshal(observed.Generation.Artifacts)
			c := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: observed.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			stopID := strings.Repeat("d", 32)
			now := time.Now().UTC()
			if reason == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			hash := c.SHA256()
			if reason == "wrong-command" {
				hash = strings.Repeat("f", 64)
			}
			grant, e := signer.SignStop(hash, c.NodeID, c.NodeGeneration, c.OperationID, stopID, now)
			if e != nil {
				t.Fatal(e)
			}
			if reason == "start-grant" {
				grant, e = signer.Sign(hash, c.NodeID, c.NodeGeneration, c.OperationID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			if reason == "wrong-stop" {
				stopID = strings.Repeat("e", 32)
			}
			if reason == "malformed" {
				stopID = "../foreign"
			}
			stoppedAt := time.Now().UTC()
			f := &stopRuntimeFake{owned: hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64), State: "stopped", StartedAt: stoppedAt.Add(-time.Minute), StoppedAt: &stoppedAt, Evidence: hostruntime.Evidence{CleanupVerified: true}}}
			if reason == "ownership" {
				f.owned.CommandSHA256 = strings.Repeat("9", 64)
			}
			node := "node-a"
			if reason == "wrong-node" {
				node = "node-b"
			}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("stop must not inspect current artifacts")
				return hostruntime.GenerationObservation{}, nil
			}}
			body, _ := json.Marshal(RuntimeStopRequest{Command: c, Grant: grant, StopOperationID: stopID})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"extra\":true}")...)
			}
			req := httptest.NewRequest("POST", "/v1/linux-runtime/authorized-stop", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if reason == "valid" {
				if w.Code != 200 || f.calls != 1 || f.original != c.OperationID || f.hash != c.SHA256() {
					t.Fatal(w.Code, w.Body.String(), f)
				}
			} else if w.Code == 200 || f.calls != 0 {
				t.Fatal("invalid authority reached manager", w.Code, w.Body.String(), f.calls)
			}
		})
	}
}
