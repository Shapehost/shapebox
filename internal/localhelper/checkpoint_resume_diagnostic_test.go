package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type resumeDiagnosticRuntime struct {
	runtimeFake
	runtimeCheckpointer
	err    error
	result hostruntime.ResumeResult
	calls  int
}

func (f *resumeDiagnosticRuntime) Resume(context.Context, hostruntime.ResumeCommand) (hostruntime.ResumeResult, error) {
	f.calls++
	return f.result, f.err
}
func diagnosticResumeFixture(t *testing.T) (machines.Command, hostruntime.GenerationObservation) {
	t.Helper()
	_, _, r := helperRecoveryCommands()
	g := runtimeObservation()
	a := g.Generation.Artifacts
	r.Manifest.Source.NodeID = "node-a"
	r.Manifest.Source.NodeGenerationSHA256 = g.SHA256
	r.Identity.NodeGenerationSHA256 = g.SHA256
	r.Manifest.Source.KernelSHA256 = a.Kernel
	r.Manifest.Source.RootFSSHA256 = a.RootFS
	r.Manifest.Source.DataDiskSHA256 = a.DataDisk
	r.Manifest.Source.FirecrackerSHA256 = a.Firecracker
	r.Manifest.Source.JailerSHA256 = a.Jailer
	r.Manifest.Source.InitrdSHA256 = a.Initrd
	r.ManifestSHA256 = r.Manifest.SHA256()
	s := r.Manifest.Source
	shape := r.Manifest.Resources
	artifacts, _ := json.Marshal(a)
	c := machines.Command{Version: 5, Action: "machine.resume", MachineID: s.MachineID, NodeID: s.NodeID, OperationID: r.Identity.OperationID, AssignmentID: r.Identity.AssignmentID, Epoch: 1, Generation: r.Identity.MachineGeneration, NodeGeneration: g.SHA256, PreviousOperationID: s.StartOperationID, PreviousCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, Artifacts: artifacts, ReservedVCPUs: shape.VCPUs, ReservedMemoryMiB: shape.MemoryBudgetMiB(), ReservedDiskMiB: shape.DiskBudgetMiB(), Template: machines.TemplateSpec{Name: "resume", Pool: "lab", ArtifactPolicyID: s.ArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB}, CheckpointResume: &r}
	r.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() || !r.Valid() {
		t.Fatalf("invalid fixture command=%t resume=%t", c.Valid(), r.Valid())
	}
	return c, g
}
func TestCheckpointResumeFailureLoggedAtHTTPBoundary(t *testing.T) {
	for _, scenario := range []string{"http-allow", "deny-probe-table", "deny-probe-cleanup", "unknown", "invalid-result", "denied", "success"} {
		t.Run(scenario, func(t *testing.T) {
			c, observation := diagnosticResumeFixture(t)
			r := *c.CheckpointResume
			secret := "GUEST_SECRET_DO_NOT_LOG /private/path bearer-token"
			cause := fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)
			failure := error(errors.New(secret))
			typed := scenario == "http-allow" || scenario == "deny-probe-table" || scenario == "deny-probe-cleanup"
			if typed {
				failure = errors.Join(fmt.Errorf("%w", &hostruntime.CheckpointResumeFailure{Stage: "network_probe", Probe: scenario, Err: cause}), hostruntime.ErrRecoveryRequired)
			}
			if scenario == "invalid-result" || scenario == "success" {
				failure = nil
			}
			fake := &resumeDiagnosticRuntime{err: failure}
			if scenario == "success" {
				result := helperRecoveryProbe().Resume
				result.Command = r
				result.Status.CommandSHA256 = r.SHA256()
				result.Runtime.CommandSHA256 = r.SHA256()
				if !result.ValidFor(r) {
					t.Fatal("invalid successful result fixture")
				}
				fake.result = result
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			now := time.Now().UTC()
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, r.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, now, now.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "denied" {
				grant.Signature = "invalid"
			}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
			raw, _ := json.Marshal(RuntimeCheckpointResumeRequest{Command: c, Grant: grant})
			request := httptest.NewRequest("POST", checkpointPrefix+"resume", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			var logs bytes.Buffer
			old := log.Writer()
			flags := log.Flags()
			prefix := log.Prefix()
			log.SetOutput(&logs)
			log.SetFlags(0)
			log.SetPrefix("")
			defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if scenario == "success" {
				if response.Code != 200 || fake.calls != 1 || logs.Len() != 0 {
					t.Fatal("success emitted failure or changed runtime delivery")
				}
				return
			}
			if scenario == "denied" {
				if response.Code != 403 || fake.calls != 0 || logs.Len() != 0 {
					t.Fatal("denied request emitted resume failure or called runtime")
				}
				return
			}
			if response.Code != 409 || response.Body.String() != "checkpoint unavailable; inspect owned journal\n" || fake.calls != 1 {
				t.Fatalf("changed failure response: %d %s", response.Code, response.Body.String())
			}
			if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), grant.Signature) || strings.Contains(logs.String(), "/private/path") {
				t.Fatal("sensitive diagnostic leaked")
			}
			var event map[string]any
			if json.Unmarshal(logs.Bytes(), &event) != nil || event["checkpoint_id"] != r.Manifest.CheckpointID || event["operation_id"] != c.OperationID || event["command_sha256"] != r.SHA256() || event["event"] != "checkpoint_resume_failure" {
				t.Fatal("missing bound structured event", logs.String())
			}
			expectedStage, expectedClass := "unknown", "unknown"
			if typed {
				expectedStage, expectedClass = "network_probe", "deadline_exceeded"
				header, ok := decodeFailureCause(response.Result().Header.Values(FailureCauseHeader))
				if !ok || header.Stage != expectedStage || header.Class != expectedClass || header.Message != "" || header.Probe != scenario || event["probe"] != scenario {
					t.Fatal("lost probe stage")
				}
			}
			if scenario == "invalid-result" {
				expectedStage, expectedClass = "response_validation", "invalid_result"
			}
			if event["stage"] != expectedStage || event["class"] != expectedClass {
				t.Fatal("wrong failure projection", event)
			}
		})
	}
}
