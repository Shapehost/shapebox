package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type restartRuntimeFake struct {
	runtimeFake
	restarts int
	spec     hostruntime.RestartSpec
}

func (f *restartRuntimeFake) Restart(_ context.Context, s hostruntime.RestartSpec) (hostruntime.PersistentStatus, error) {
	f.restarts++
	f.spec = s
	return hostruntime.PersistentStatus{OperationID: s.OperationID, CommandSHA256: s.CommandSHA256}, nil
}
func TestRuntimeRestartDispatchBindsRetainedPredecessor(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "valid", true: "changed predecessor"}[changed], func(t *testing.T) {
			observed := runtimeObservation()
			artifacts, _ := json.Marshal(observed.Generation.Artifacts)
			c := machines.Command{Version: 2, Action: "machine.start", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: observed.SHA256, Epoch: 1, Generation: 2, PreviousOperationID: strings.Repeat("4", 32), PreviousCommandSHA256: strings.Repeat("a", 64), DiskOwnerOperationID: strings.Repeat("4", 32), Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
			if !c.Valid() {
				t.Fatal("invalid fixture")
			}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			grant, e := signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			if changed {
				c.PreviousCommandSHA256 = strings.Repeat("b", 64)
			}
			f := &restartRuntimeFake{}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
			raw, _ := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
			req := httptest.NewRequest("POST", "/v1/linux-runtime/start", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if changed {
				if w.Code != 403 || f.restarts != 0 {
					t.Fatal(w.Code, f)
				}
			} else if w.Code != 200 || f.restarts != 1 || f.starts != 0 || f.spec.PreviousOperationID != c.PreviousOperationID || f.spec.PreviousCommandSHA256 != c.PreviousCommandSHA256 || f.spec.DiskOwnerOperationID != c.DiskOwnerOperationID || f.spec.Generation != 2 {
				t.Fatal(w.Code, f)
			}
		})
	}
}

func TestRuntimeColdOriginRestartPreservesEffectiveProfile(t *testing.T) {
	for _, cold := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy omitted", true: "cold explicit effective"}[cold], func(t *testing.T) {
			observed := runtimeObservation()
			artifacts, _ := json.Marshal(observed.Generation.Artifacts)
			c := machines.Command{Version: 2, Action: "machine.start", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: observed.SHA256, Epoch: 1, Generation: 2, PreviousOperationID: strings.Repeat("4", 32), PreviousCommandSHA256: strings.Repeat("a", 64), DiskOwnerOperationID: strings.Repeat("4", 32), Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
			if cold {
				c.Generation = 4
				c.ColdOrigin = &hostruntime.CheckpointColdOrigin{Version: 1, ColdOperationID: c.DiskOwnerOperationID, ColdCommandSHA256: c.PreviousCommandSHA256, ColdMachineCommandSHA256: strings.Repeat("b", 64), ColdResultSHA256: strings.Repeat("c", 64), ColdGeneration: 3, TargetProfileSHA256: strings.Repeat("d", 64), SourceDiskOwnerOperationID: strings.Repeat("6", 32), SourceCleanupOperationID: strings.Repeat("7", 32), SourceCleanupSHA256: strings.Repeat("e", 64)}
			}
			if !c.Valid() {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, e := signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			f := &profileRuntimeFake{runtimeFake: &runtimeFake{}}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
			raw, _ := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
			req := httptest.NewRequest("POST", "/v1/linux-runtime/start", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != 200 || f.starts != 1 {
				t.Fatalf("dispatch: %d %s", w.Code, w.Body.String())
			}
			if cold {
				if f.shape == nil || *f.shape != c.Template.EffectiveRuntimeProfile() {
					t.Fatal("cold effective shape lost")
				}
			} else if f.shape != nil {
				t.Fatal("legacy omitted shape changed")
			}
		})
	}
}
