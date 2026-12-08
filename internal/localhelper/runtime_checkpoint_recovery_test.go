package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func helperRecoveryCommands() (hostruntime.SuspendCommand, checkpoint.Manifest, hostruntime.ResumeCommand) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	shape := runtimeprofile.Legacy()
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	s := hostruntime.SuspendCommand{Version: 1, CheckpointID: strings.Repeat("c", 32), Source: checkpoint.Source{ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1, NodeID: "lab", NodeGenerationSHA256: hash, StartOperationID: id, StartCommandSHA256: hash, SuspendOperationID: strings.Repeat("d", 32), DiskOwnerOperationID: id, ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic", ProfileSHA256: hash, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: hash, RootFSSHA256: hash, DataDiskSHA256: hash, FirecrackerSHA256: hash, JailerSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef"}, Compatibility: checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: hash, MicrocodeFingerprintSHA256: hash, FirecrackerVersion: "1.12", JailerVersion: "1.12", DeviceLayoutSHA256: hash}, Resources: shape, IssuedAt: now}
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: s.CheckpointID, Source: s.ManifestSource(), Compatibility: s.Compatibility, Resources: shape, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: hash}, State: checkpoint.Artifact{Bytes: 4096, SHA256: hash}}, CreatedAt: now.Add(time.Second)}
	r := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: strings.Repeat("e", 64), Manifest: m, ManifestSHA256: m.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("f", 32), MachineGeneration: 2, AssignmentID: strings.Repeat("e", 32), AssignmentEpoch: 1, NodeGenerationSHA256: hash}, CurrentCompatibility: m.Compatibility, IssuedAt: now.Add(3 * time.Second)}
	return s, m, r
}
func helperRecoveryProbe() hostruntime.CheckpointRecoveryProbe {
	_, _, c := helperRecoveryCommands()
	c.MachineCommandSHA256 = strings.Repeat("9", 64)
	boot := c.Manifest.Source.GuestBootID
	status := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: c.ProfileSHA256, State: "running", GuestBootID: boot, StartedAt: c.IssuedAt.Add(time.Second), RuntimeProfile: &c.Manifest.Resources, RuntimeProfileSHA256: c.Manifest.Resources.SHA256(), Evidence: hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
	result := hostruntime.ResumeResult{Version: 1, Command: c, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), HostBootID: c.CurrentCompatibility.HostBootID, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: status.StartedAt.Add(time.Second)}
	now := time.Now().UTC()
	return hostruntime.CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: result, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
}

type recoveryObserverFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *recoveryObserverFake) ProbeCheckpointRecovery(_ context.Context, q hostruntime.CheckpointRecoveryProbe) (hostruntime.CheckpointRecoveryProbeResult, error) {
	f.calls++
	r := hostruntime.CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64), ObservedAt: time.Now().UTC(), Classification: hostruntime.CheckpointRecoveryClassification}
	if f.bad {
		r.Classification = "stopped"
	}
	return r, nil
}
func TestCheckpointRecoveryHelperDedicatedAuthority(t *testing.T) {
	for _, scenario := range []string{"valid", "scope", "expiry", "changed_receipt", "invalid_result", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			q := helperRecoveryProbe()
			if !q.Valid() {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointRecoveryProbeScope
			if scenario == "scope" {
				scope = executiongrant.CheckpointCleanupScope
			}
			until := q.ExpiresAt
			if scenario == "expiry" {
				until = until.Add(time.Second)
			}
			c := q.Resume.Command
			grant, err := signer.SignCheckpoint(scope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, time.Now().UTC(), until)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "changed_receipt" {
				q.Resume.Runtime.StartTicks++
			}
			raw, _ := json.Marshal(RuntimeCheckpointRecoveryRequest{Probe: q, Grant: grant})
			if scenario == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(",\"extra\":true}")...)
			}
			fake := &recoveryObserverFake{bad: scenario == "invalid_result"}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("historical probe demanded fresh generation")
				return hostruntime.GenerationObservation{}, nil
			}}
			request := httptest.NewRequest("POST", checkpointPrefix+"recovery-probe", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if scenario == "valid" {
				if response.Code != 200 || fake.calls != 1 {
					t.Fatal(response.Code, response.Body.String())
				}
			} else {
				if response.Code == 200 {
					t.Fatal("invalid probe accepted")
				}
				if scenario != "invalid_result" && fake.calls != 0 {
					t.Fatal("invalid authority reached observer")
				}
			}
		})
	}
}
