package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type runtimeFake struct {
	starts             int
	inspected, stopped string
}

func (f *runtimeFake) Start(_ context.Context, id, hash string) (hostruntime.PersistentStatus, error) {
	f.starts++
	return hostruntime.PersistentStatus{OperationID: id, CommandSHA256: hash}, nil
}
func (f *runtimeFake) Inspect(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.inspected = id
	return hostruntime.PersistentStatus{OperationID: id}, nil
}
func (f *runtimeFake) Stop(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.stopped = id
	return hostruntime.PersistentStatus{OperationID: id}, nil
}
func runtimeObservation() hostruntime.GenerationObservation {
	g := hostruntime.HostGeneration{Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("c", 64), Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}, PreflightPolicySHA256: strings.Repeat("e", 64), Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
	b, _ := json.Marshal(g)
	h := sha256.Sum256(b)
	return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: hex.EncodeToString(h[:]), RestrictedNetwork: true}
}

func runtimeCreateCommand(t *testing.T, g hostruntime.GenerationObservation) machines.Command {
	t.Helper()
	a, err := json.Marshal(g.Generation.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	return machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: g.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
}

func TestRuntimeStartChecksAuthorityBeforeManager(t *testing.T) {
	for _, reason := range []string{"valid", "valid_profile", "valid_profile_bound", "omitted_profile_bound", "node", "resources", "hash", "expired", "generation", "artifacts", "unqualified_profile", "profile_mismatch", "explicit_profile_without_fleet"} {
		t.Run(reason, func(t *testing.T) {
			g := runtimeObservation()
			if reason == "valid_profile_bound" || reason == "omitted_profile_bound" {
				base := runtimeprofile.Legacy()
				g.Generation.RuntimeProfile = &base
				g.Generation.RuntimeProfileSHA256 = base.SHA256()
				raw, err := json.Marshal(g.Generation)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(raw)
				g.SHA256 = hex.EncodeToString(digest[:])
				if !g.Valid() {
					t.Fatal("invalid explicit base fixture")
				}
			}
			c := runtimeCreateCommand(t, g)

			if reason == "valid_profile" || reason == "valid_profile_bound" || reason == "unqualified_profile" || reason == "profile_mismatch" || reason == "explicit_profile_without_fleet" {
				shape := runtimeprofile.Legacy()
				if reason == "unqualified_profile" {
					shape.PidsMax = 128
				}
				c.Template.RuntimeProfile = &shape
				c.Template.RuntimeProfileSHA256 = shape.SHA256()
				if reason == "profile_mismatch" {
					c.Template.RuntimeProfileSHA256 = strings.Repeat("f", 64)
				}
			}
			if reason == "node" {
				c.NodeID = "node-b"
			}
			if reason == "resources" {
				c.Template.MemoryMiB = 512
				c.ReservedMemoryMiB = 1024
			}
			if reason == "generation" {
				c.NodeGeneration = strings.Repeat("a", 64)
			}
			if reason == "artifacts" {
				aa := *g.Generation.Artifacts
				aa.Kernel = strings.Repeat("f", 64)
				c.Artifacts, _ = json.Marshal(aa)
			}
			p, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			s, e := executiongrant.NewSigner(p)
			if e != nil {
				t.Fatal(e)
			}
			now := time.Now()
			if reason == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			hash := c.SHA256()
			if reason == "hash" {
				hash = strings.Repeat("f", 64)
			}
			grant, e := s.Sign(hash, c.NodeID, c.NodeGeneration, c.OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			f := &runtimeFake{}
			var manager persistentRuntime = f
			profiled := &profileRuntimeFake{runtimeFake: f}
			if reason == "valid_profile" || reason == "valid_profile_bound" || reason == "omitted_profile_bound" {
				manager = profiled
			}
			h := runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: "node-a", PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
			body, _ := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
			r := httptest.NewRequest("POST", "/v1/linux-runtime/start", bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if reason == "valid" || reason == "valid_profile" || reason == "valid_profile_bound" {
				if w.Code != 200 || f.starts != 1 {
					t.Fatal(w.Code, w.Body.String(), f.starts)
				}
				if (reason == "valid_profile" || reason == "valid_profile_bound") && (profiled.shape == nil || *profiled.shape != runtimeprofile.Legacy()) {
					t.Fatal("explicit profile was not carried to runtime")
				}
			} else if w.Code == 200 || f.starts != 0 {
				t.Fatal("invalid authority reached manager", reason, w.Code, f.starts)
			}
		})
	}
}
func TestRuntimeInspectStopPreserveOperationScope(t *testing.T) {
	f := &runtimeFake{}
	h := runtimeHandler{manager: f}
	id := strings.Repeat("a", 32)
	for _, action := range []string{"inspect", "stop"} {
		for _, target := range []string{id, "../foreign"} {
			body, _ := json.Marshal(map[string]string{"operation_id": target})
			r := httptest.NewRequest("POST", "/v1/linux-runtime/"+action, bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if target == id && w.Code != 200 {
				t.Fatal(w.Code)
			}
			if target != id && w.Code == 200 {
				t.Fatal("invalid target accepted")
			}
		}
	}
	if f.inspected != id || f.stopped != id || f.starts != 0 {
		t.Fatal(f)
	}
}

// The helper passes the signed immutable shape to a supporting backend only.
type profileRuntimeFake struct {
	*runtimeFake
	shape *runtimeprofile.Shape
}

func (f *profileRuntimeFake) StartProfile(ctx context.Context, id, hash, mode string, shape *runtimeprofile.Shape) (hostruntime.PersistentStatus, error) {
	f.shape = shape
	return f.Start(ctx, id, hash)
}
func (f *profileRuntimeFake) RestartProfile(ctx context.Context, spec hostruntime.RestartSpec, mode string, shape *runtimeprofile.Shape) (hostruntime.PersistentStatus, error) {
	f.shape = shape
	return f.Start(ctx, spec.OperationID, spec.CommandSHA256)
}
