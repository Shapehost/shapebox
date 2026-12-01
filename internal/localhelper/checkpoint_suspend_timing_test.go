package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type suspendDiagnosticRuntime struct {
	runtimeFake
	runtimeCheckpointer
	err      error
	calls    int
	deadline time.Time
	bounded  bool
}

func (f *suspendDiagnosticRuntime) Suspend(ctx context.Context, _ hostruntime.SuspendCommand) (hostruntime.SuspendResult, error) {
	f.calls++
	f.deadline, f.bounded = ctx.Deadline()
	return hostruntime.SuspendResult{}, f.err
}

// timedSuspendRuntime drives the real hostruntime timer: a zero manager
// refuses the empty command at admission and reports its timing to the
// observer the handler installed.
type timedSuspendRuntime struct {
	suspendDiagnosticRuntime
}

func (f *timedSuspendRuntime) Suspend(ctx context.Context, c hostruntime.SuspendCommand) (hostruntime.SuspendResult, error) {
	if _, e := (&hostruntime.PersistentManager{}).Suspend(ctx, hostruntime.SuspendCommand{}); !errors.Is(e, hostruntime.ErrInvalid) {
		return hostruntime.SuspendResult{}, fmt.Errorf("zero manager admitted an empty command: %v", e)
	}
	return f.suspendDiagnosticRuntime.Suspend(ctx, c)
}

// A failed suspend that reached the manager logs, after its failure event,
// one checkpoint_suspend_timing line: the grant budget, the stage it failed
// in and integer stage times only.
func TestCheckpointSuspendTimingLoggedAtHTTPBoundary(t *testing.T) {
	c, _, _ := helperRecoveryCommands()
	observation := runtimeObservation()
	a := observation.Generation.Artifacts
	c.Source.NodeGenerationSHA256 = observation.SHA256
	c.Source.KernelSHA256, c.Source.RootFSSHA256, c.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	c.Source.FirecrackerSHA256, c.Source.JailerSHA256, c.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	c.Resources = observation.Generation.EffectiveRuntimeProfile()
	c.Source.RuntimeProfileSHA256 = c.Resources.SHA256()
	if !c.Valid() {
		t.Fatal("invalid suspend fixture")
	}
	fake := &timedSuspendRuntime{suspendDiagnosticRuntime{err: errors.New("GUEST_SECRET_DO_NOT_LOG")}}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	now := time.Now().UTC()
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, c.SHA256(), c.Source.NodeID, c.Source.NodeGenerationSHA256, c.Source.SuspendOperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
	raw, _ := json.Marshal(RuntimeCheckpointSuspendRequest{Command: c, Grant: grant})
	request := httptest.NewRequest("POST", checkpointPrefix+"suspend", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	var logs bytes.Buffer
	old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 409 || fake.calls != 1 {
		t.Fatalf("changed failure response: %d calls %d", response.Code, fake.calls)
	}
	lines := strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("want the timing event only, got %q", logs.String())
	}
	if strings.Contains(logs.String(), "GUEST_SECRET") || strings.Contains(logs.String(), grant.Signature) {
		t.Fatal("sensitive text in the timing event", logs.String())
	}
	var event struct {
		Version       int              `json:"version"`
		Event         string           `json:"event"`
		CheckpointID  string           `json:"checkpoint_id"`
		OperationID   string           `json:"operation_id"`
		CommandSHA256 string           `json:"command_sha256"`
		Outcome       string           `json:"outcome"`
		Stage         string           `json:"stage"`
		GrantBudgetMS *int64           `json:"grant_budget_ms"`
		TotalMS       *int64           `json:"total_ms"`
		StagesMS      map[string]int64 `json:"stages_ms"`
	}
	d := json.NewDecoder(strings.NewReader(lines[0]))
	d.DisallowUnknownFields()
	if d.Decode(&event) != nil {
		t.Fatal("timing event has unknown fields", lines[0])
	}
	if event.Version != 1 || event.Event != "checkpoint_suspend_timing" || event.CheckpointID != c.CheckpointID || event.OperationID != c.Source.SuspendOperationID || event.CommandSHA256 != c.SHA256() {
		t.Fatal("timing event identity", lines[0])
	}
	if event.Outcome != "failed" || event.Stage != "admission" || event.TotalMS == nil || *event.TotalMS < 0 {
		t.Fatal("timing event outcome", lines[0])
	}
	if event.GrantBudgetMS == nil || *event.GrantBudgetMS <= 0 || *event.GrantBudgetMS > 30000 {
		t.Fatal("timing event budget is not the grant's", lines[0])
	}
	if len(event.StagesMS) != 3 {
		t.Fatal("timing event stages", lines[0])
	}
	for _, s := range []string{"dispatch", "lock_wait", "admission"} {
		if v, ok := event.StagesMS[s]; !ok || v < 0 {
			t.Fatal("timing event lacks stage "+s, lines[0])
		}
	}
}

// The event's projection of a timing: outcome, stage, budget and every stage
// in whole milliseconds, clamped to [0, 1 h]; a refused result is failed.
func TestCheckpointSuspendTimingEventProjection(t *testing.T) {
	c, _, _ := helperRecoveryCommands()
	timing := hostruntime.SuspendTiming{Version: hostruntime.SuspendTimingVersion, Outcome: hostruntime.SuspendOutcomeCompleted, Stage: hostruntime.SuspendStageReceipt, HasDeadline: true, GrantBudget: 29999999 * time.Microsecond, Total: 12345678 * time.Microsecond,
		Stages: []hostruntime.SuspendTimingStage{{Name: hostruntime.SuspendStagePause, Duration: 1500 * time.Microsecond}, {Name: hostruntime.SuspendStageSnapshotCreate, Duration: 9876543 * time.Microsecond}, {Name: hostruntime.SuspendStageCaptureCopy, Duration: 2 * time.Hour}, {Name: hostruntime.SuspendStageReceipt, Duration: -time.Second}}}
	for _, tc := range []struct {
		name      string
		timing    hostruntime.SuspendTiming
		delivered bool
		want      string
	}{
		{"completed", timing, true, `{"version":1,"event":"checkpoint_suspend_timing","checkpoint_id":"` + c.CheckpointID + `","operation_id":"` + c.Source.SuspendOperationID + `","command_sha256":"` + c.SHA256() + `","outcome":"completed","stage":"receipt","grant_budget_ms":29999,"total_ms":12345,"stages_ms":{"capture_copy":3600000,"pause":1,"receipt":0,"snapshot_create":9876}}`},
		{"refused result", timing, false, `"outcome":"failed"`},
		{"replayed", func() hostruntime.SuspendTiming {
			x := timing
			x.Outcome = hostruntime.SuspendOutcomeReplayed
			return x
		}(), true, `"outcome":"replayed"`},
		{"no deadline", func() hostruntime.SuspendTiming {
			x := timing
			x.HasDeadline, x.GrantBudget = false, time.Second
			return x
		}(), true, `"stage":"receipt","total_ms":12345`},
		{"not reached", hostruntime.SuspendTiming{}, true, ""},
		{"other version", func() hostruntime.SuspendTiming { x := timing; x.Version = 2; return x }(), true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
			log.SetOutput(&logs)
			log.SetFlags(0)
			log.SetPrefix("")
			defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
			logCheckpointSuspendTiming(c, tc.timing, tc.delivered)
			got := strings.TrimSuffix(logs.String(), "\n")
			switch {
			case tc.want == "":
				if got != "" {
					t.Fatalf("logged %q for a timing never reported", got)
				}
			case tc.name == "completed":
				if got != tc.want {
					t.Fatalf("event\n%s\nwant\n%s", got, tc.want)
				}
			default:
				if !strings.Contains(got, tc.want) {
					t.Fatalf("event %s lacks %s", got, tc.want)
				}
				if tc.name == "no deadline" && strings.Contains(got, "grant_budget_ms") {
					t.Fatalf("event %s has a budget without a deadline", got)
				}
			}
		})
	}
}

// deliveredSuspendRuntime drives the real timer like timedSuspendRuntime, then
// returns a result valid for the command, so the handler delivers it.
type deliveredSuspendRuntime struct {
	suspendDiagnosticRuntime
	result hostruntime.SuspendResult
}

func (f *deliveredSuspendRuntime) Suspend(ctx context.Context, c hostruntime.SuspendCommand) (hostruntime.SuspendResult, error) {
	f.calls++
	if _, e := (&hostruntime.PersistentManager{}).Suspend(ctx, hostruntime.SuspendCommand{}); !errors.Is(e, hostruntime.ErrInvalid) {
		return hostruntime.SuspendResult{}, fmt.Errorf("zero manager admitted an empty command: %v", e)
	}
	return f.result, nil
}

// A delivered suspend logs its timing line too, and only that line: the
// completed suspends are the ones the I5 harness summarizes. The outcome is
// the manager's own report (here the zero manager's refusal at admission);
// delivery never turns a reported timing into another outcome.
func TestCheckpointSuspendTimingLoggedOnDelivery(t *testing.T) {
	c, _, _ := helperRecoveryCommands()
	observation := runtimeObservation()
	a := observation.Generation.Artifacts
	c.Source.NodeGenerationSHA256 = observation.SHA256
	c.Source.KernelSHA256, c.Source.RootFSSHA256, c.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	c.Source.FirecrackerSHA256, c.Source.JailerSHA256, c.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	c.Resources = observation.Generation.EffectiveRuntimeProfile()
	c.Source.RuntimeProfileSHA256 = c.Resources.SHA256()
	hash := strings.Repeat("b", 64)
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: c.CheckpointID, Source: c.ManifestSource(), Network: c.Network, Compatibility: c.Compatibility, Resources: c.Resources, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Memory: checkpoint.Artifact{Bytes: c.Resources.MemoryMiB << 20, SHA256: hash}, State: checkpoint.Artifact{Bytes: 4096, SHA256: hash}}, CreatedAt: c.IssuedAt.Add(time.Second)}
	result := hostruntime.SuspendResult{Version: 1, Command: c, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: helperCollectRuntime(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("1", 64), ExitedAt: m.CreatedAt.Add(time.Second)}, CompletedAt: m.CreatedAt.Add(2 * time.Second)}
	if !c.Valid() || !result.ValidFor(c) {
		t.Fatal("invalid delivered suspend fixture")
	}
	fake := &deliveredSuspendRuntime{result: result}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	now := time.Now().UTC()
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, c.SHA256(), c.Source.NodeID, c.Source.NodeGenerationSHA256, c.Source.SuspendOperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil }}
	raw, _ := json.Marshal(RuntimeCheckpointSuspendRequest{Command: c, Grant: grant})
	request := httptest.NewRequest("POST", checkpointPrefix+"suspend", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	var logs bytes.Buffer
	old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	var delivered hostruntime.SuspendResult
	if response.Code != 200 || fake.calls != 1 || json.Unmarshal(response.Body.Bytes(), &delivered) != nil || !delivered.ValidFor(c) {
		t.Fatalf("suspend not delivered: %d calls %d %s", response.Code, fake.calls, response.Body.String())
	}
	lines := strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n")
	if len(lines) != 1 || strings.Contains(logs.String(), grant.Signature) {
		t.Fatalf("want exactly the timing event, got %q", logs.String())
	}
	var event map[string]any
	if json.Unmarshal([]byte(lines[0]), &event) != nil || event["event"] != "checkpoint_suspend_timing" || event["checkpoint_id"] != c.CheckpointID || event["command_sha256"] != c.SHA256() || event["outcome"] != "failed" || event["stage"] != "admission" {
		t.Fatal("delivered suspend timing event", lines[0])
	}
}
