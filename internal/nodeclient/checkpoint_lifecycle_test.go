package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func checkpointLifecycleFixture(t *testing.T) (machines.Command, hostruntime.ResumeResult) {
	t.Helper()
	c := testAssignedCommand()
	_, s := nodeCheckpointFixture()
	m := s.Manifest
	var a hostruntime.RuntimeArtifacts
	if err := json.Unmarshal(c.Artifacts, &a); err != nil {
		t.Fatal(err)
	}
	m.Source.ArtifactPolicyID = c.Template.ArtifactPolicyID
	m.Source.KernelSHA256 = a.Kernel
	m.Source.RootFSSHA256 = a.RootFS
	m.Source.DataDiskSHA256 = a.DataDisk
	m.Source.InitrdSHA256 = a.Initrd
	m.Source.FirecrackerSHA256 = a.Firecracker
	m.Source.JailerSHA256 = a.Jailer
	c.PreviousCommandSHA256 = c.SHA256()
	c.PreviousOperationID = c.OperationID
	c.DiskOwnerOperationID = c.OperationID
	c.Version = 5
	c.Action = "machine.resume"
	c.OperationID = strings.Repeat("6", 32)
	c.AssignmentID = strings.Repeat("7", 32)
	c.Generation = 2
	r := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: m.Source.ProfileSHA256, Manifest: m, ManifestSHA256: m.SHA256(), CurrentCompatibility: m.Compatibility, Identity: checkpoint.ResumeIdentity{OperationID: c.OperationID, AssignmentID: c.AssignmentID, AssignmentEpoch: c.Epoch, MachineGeneration: c.Generation, NodeGenerationSHA256: c.NodeGeneration}, IssuedAt: time.Now().UTC().Add(-time.Second)}
	c.CheckpointResume = &r
	r.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	status := runtimeStatusFixture(c)
	status.StartedAt = time.Now().UTC()
	status.ProfileSHA256 = r.ProfileSHA256
	status.RuntimeProfile = &m.Resources
	status.RuntimeProfileSHA256 = m.Resources.SHA256()
	result := hostruntime.ResumeResult{Version: 1, Command: r, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: m.Compatibility.HostBootID, PID: 123, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, CompletedAt: time.Now().UTC()}
	if !c.Valid() || !result.ValidFor(r) {
		t.Fatal("invalid resume fixture", c.Valid(), result.ValidFor(r), "manifest", m.Valid(), "resume", r.Valid(), "shape", c.Template.EffectiveRuntimeProfile(), m.Resources)
	}
	return c, result
}

func TestCheckpointLifecycleIncorporationLostAckAndHistoricalReplay(t *testing.T) {
	command, result := checkpointLifecycleFixture(t)
	calls := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/ack" {
			t.Error("unexpected authority or liveness request", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		calls++
		if calls == 1 {
			http.Error(w, "lost", 503)
			return
		}
		json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()})
	}))
	c := open()
	if err := c.incorporateCheckpointResume(context.Background(), command, result); err == nil {
		t.Fatal("lost ACK hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	if err := c.incorporateCheckpointResume(context.Background(), command, result); err != nil {
		t.Fatal(err)
	}
	commands, receipts, err := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if err != nil || commands[command.OperationID].SHA256() != command.SHA256() || !validCommandReceipt(receipts[command.OperationID], command) {
		t.Fatal("missing lifecycle identity", err)
	}
	// A historical resume replay must not replace later stopped runtime evidence.
	stopped := result.Status
	stopped.State = "stopped"
	when := time.Now().UTC()
	stopped.StoppedAt = &when
	stopped.Evidence.CleanupVerified = true
	sentinel := runtimeReportState{Version: 1, Report: machines.RuntimeObservation{ReportKey: strings.Repeat("b", 32), OperationID: command.OperationID, CommandSHA256: command.SHA256(), ObservedAt: when, Status: stopped}}
	if err = c.saveRuntimeReport(sentinel); err != nil {
		t.Fatal(err)
	}
	if err = c.incorporateCheckpointResume(context.Background(), command, result); err != nil {
		t.Fatal(err)
	}
	records, err := c.readRuntimeReports(commands)
	if err != nil || records[command.OperationID].Report.Status.State != "stopped" || calls != 2 {
		t.Fatal("historical result changed current evidence", err, calls)
	}
}
func TestCheckpointLifecycleRejectsWrongResultBeforePersistence(t *testing.T) {
	command, result := checkpointLifecycleFixture(t)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request") }))
	c := open()
	defer c.Close()
	result.Runtime.OperationID = strings.Repeat("f", 32)
	if err := c.incorporateCheckpointResume(context.Background(), command, result); err == nil {
		t.Fatal("wrong result accepted")
	}
	if _, err := os.Stat(filepath.Join(c.cfg.StateDirectory, "command-inbox")); !os.IsNotExist(err) {
		t.Fatal("invalid result persisted", err)
	}
}

func TestCheckpointResumeFullInboxRefusesBeforeHelper(t *testing.T) {
	command, _ := checkpointLifecycleFixture(t)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	authorized := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/checkpoints/resume-authorize" {
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		authorized++
		now := time.Now().UTC()
		grant, e := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, now.Add(30*time.Second))
		if e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(map[string]any{"grant": grant})
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	if err = c.ensureCommandInbox(dir); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1024; i++ {
		old := testAssignedCommand()
		old.OperationID = fmt.Sprintf("%032x", i+100)
		raw, e := canonicalCommand(old)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, old.OperationID+".command.json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	helperCalls := 0
	c.SetCheckpointRuntime(CheckpointRuntime{ResumeLookup: func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error) {
		return hostruntime.ResumeResult{}, false, nil
	}, Resume: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.ResumeResult, error) {
		helperCalls++
		return hostruntime.ResumeResult{}, nil
	}})
	state, e := checkpointAssigned(machines.CheckpointOperation{ID: command.CheckpointResume.Manifest.CheckpointID, NodeID: command.NodeID, State: "resuming", ResumeCommand: &command})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.flushCheckpoint(context.Background(), state); e == nil {
		t.Fatal("full inbox accepted")
	}
	if authorized != 1 || helperCalls != 0 {
		t.Fatal("privileged resume before reservation", authorized, helperCalls)
	}
}

func TestCheckpointReservedAssignmentCannotColdStart(t *testing.T) {
	command, _ := checkpointLifecycleFixture(t)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/commands/ack" {
			t.Error("unexpected fresh authority", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()})
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	if err := c.prepareCheckpointResume(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) { return nil, nil })
	c.SetRuntimeHelpers(func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		t.Error("cold start called")
		return hostruntime.PersistentStatus{}, nil
	}, nil, nil)
	if _, err := c.RuntimeCommand(context.Background(), command.OperationID, "start"); err == nil {
		t.Fatal("reserved resume cold-started")
	}
}
