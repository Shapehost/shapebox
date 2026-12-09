package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// CKP-12 remainder: a failed transition preparation or launch journals the
// helper's typed cause with attempt_kind=transition and its phase, reports
// it once with the optional fields, and the delivery still fails with the
// original error. Nothing is retried and the launch journal keeps its rules.
func TestTransitionResumeFailureCauseJournaledAndReported(t *testing.T) {
	cause := hostruntime.FailureCause{Version: 1, Stage: "transition_provenance", Class: "unknown", Message: "root host generation changed"}
	for _, tc := range []struct {
		name, phase string
		helper      error
		cpStatus    int
		cpBody      string
		reports     int
		journal     string
		reportLine  string
	}{
		{"prepare typed", "prepare", &causedRejection{cause: cause, ok: true}, 200, "", 1, `"stage":"transition_provenance"`, `"outcome":"recorded"}`},
		{"launch typed", "launch", &causedRejection{cause: cause, ok: true}, 200, "", 1, `"message":"root host generation changed"`, `"outcome":"recorded"}`},
		{"prepare rev_s3 helper", "prepare", errors.New("helper probe rejected"), 200, "", 0, `"cause":"unavailable"`, ""},
		{"launch rev_s3 helper", "launch", errors.New("helper probe rejected"), 200, "", 0, `"cause":"unavailable"`, ""},
		{"launch invalid cause", "launch", &causedRejection{cause: hostruntime.FailureCause{Version: 1, Stage: "GUEST", Class: "unknown"}, ok: true}, 200, "", 0, `"cause":"unavailable"`, ""},
		// A #663 CP decodes strictly and refuses the new optional fields.
		{"launch 663 cp", "launch", &causedRejection{cause: cause, ok: true}, 400, `{"error":"invalid_request"}`, 1, `"phase":"launch"`, `"outcome":"not_recorded","status":400`},
		{"prepare rev_s3 cp", "prepare", &causedRejection{cause: cause, ok: true}, 403, `{"error":"invalid_origin"}`, 1, `"attempt_kind":"transition"`, `"outcome":"not_recorded","status":403`},
		{"launch cp refuses", "launch", &causedRejection{cause: cause, ok: true}, 409, `{"error":"conflict"}`, 1, `"phase":"launch"`, `"outcome":"not_recorded","status":409`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command, _ := transitionNodeCommand(t)
			q := *command.CheckpointTransition
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var reports []machines.CheckpointResumeFailureReport
			var raws []string
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				send := func(v any) { json.NewEncoder(w).Encode(v) }
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-resume-select":
					send(map[string]any{"checkpoint": machines.TransitionOperation{CheckpointID: q.Manifest.CheckpointID, Command: command}})
				case "/v1/nodes/checkpoints/transition-resume-prepare-authorize":
					now := time.Now().UTC().Add(-time.Minute)
					request := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
					g, _ := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, request.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, request.ExpiresAt)
					send(map[string]any{"request": request, "grant": g})
				case "/v1/nodes/checkpoints/transition-resume-authorization-lookup":
					send(map[string]any{"found": false})
				case "/v1/nodes/checkpoints/transition-resume-authorize":
					var execution hostruntime.TransitionResumeExecution
					if json.NewDecoder(r.Body).Decode(&execution) != nil {
						t.Error("execution decode")
					}
					now := time.Now().UTC()
					g, _ := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, now.Add(30*time.Second))
					send(map[string]any{"grant": g})
				case "/v1/nodes/commands/ack":
					send(machines.CommandReceipt{Scope: "assignment_received", OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC()})
				case "/v1/nodes/checkpoints/resume-failure":
					var buf bytes.Buffer
					buf.ReadFrom(r.Body)
					raws = append(raws, buf.String())
					var in machines.CheckpointResumeFailureReport
					d := json.NewDecoder(&buf)
					d.DisallowUnknownFields()
					if d.Decode(&in) != nil {
						t.Error("undecodable report")
					}
					reports = append(reports, in)
					if tc.cpStatus != 200 {
						http.Error(w, tc.cpBody, tc.cpStatus)
						return
					}
					send(map[string]any{"recorded": true, "replay": false})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			prepares, executes := 0, 0
			runtime := CheckpointRuntime{TransitionResumePrepare: func(_ context.Context, _ string, request hostruntime.TransitionResumePreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionResumePreparation, error) {
				prepares++
				if tc.phase == "prepare" {
					return hostruntime.TransitionResumePreparation{}, tc.helper
				}
				e := q.Evidence
				return hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("d", 32), SourceProvenanceSHA256: e.Source.ProvenanceSHA256, TargetProvenanceSHA256: e.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestDigest(e.Target.Root), CurrentLaneSHA256: e.TargetNodeGenerationSHA256, PayloadInventorySHA256: strings.Repeat("e", 64), PreparedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt}, nil
			}, TransitionResumeLookup: func(context.Context, string, hostruntime.TransitionResumeCommand) (hostruntime.TransitionResumeResult, bool, error) {
				return hostruntime.TransitionResumeResult{}, false, nil
			}, TransitionResumeExecute: func(context.Context, string, hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
				executes++
				return hostruntime.TransitionResumeResult{}, tc.helper
			}}
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fixture"
			client.SetCheckpointRuntime(runtime)
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			defer slog.SetDefault(old)
			err := client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, command.SHA256())
			wantExecutes := 0
			if tc.phase == "launch" {
				wantExecutes = 1
			}
			if !errors.Is(err, tc.helper) || prepares != 1 || executes != wantExecutes {
				t.Fatalf("delivery outcome changed: %v prepares=%d executes=%d", err, prepares, executes)
			}
			if len(reports) != tc.reports {
				t.Fatalf("reports %d, want %d", len(reports), tc.reports)
			}
			if tc.reports == 1 {
				want := machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: q.Manifest.CheckpointID, OperationID: command.OperationID, CommandSHA256: q.SHA256(), AttemptKind: "transition", Phase: tc.phase, Cause: cause}
				if reports[0] != want || !want.Valid() {
					t.Fatalf("report\n got %+v\nwant %+v", reports[0], want)
				}
				if !strings.Contains(raws[0], `"attempt_kind":"transition","phase":"`+tc.phase+`"`) {
					t.Fatal("report wire form", raws[0])
				}
			}
			out := logs.String()
			if n := strings.Count(out, `"msg":"checkpoint_resume_failure_cause"`); n != 1 {
				t.Fatalf("journal events %d, want exactly one: %s", n, out)
			}
			for _, want := range []string{tc.journal, `"attempt_kind":"transition"`, `"phase":"` + tc.phase + `"`, `"operation_id":"` + command.OperationID + `"`, `"command_sha256":"` + q.SHA256() + `"`} {
				if !strings.Contains(out, want) {
					t.Fatalf("journal event missing %s: %s", want, out)
				}
			}
			if tc.reportLine == "" && strings.Contains(out, "checkpoint_resume_failure_report") {
				t.Fatal("report outcome without a report", out)
			}
			if tc.reportLine != "" && !strings.Contains(out, tc.reportLine) {
				t.Fatalf("report outcome missing %s: %s", tc.reportLine, out)
			}
			if strings.Contains(out, "GUEST") {
				t.Fatal("invalid cause value journaled")
			}
		})
	}
}

// The ordinary report's wire form is unchanged by the optional fields.
func TestCheckpointResumeFailureReportOrdinaryWireForm(t *testing.T) {
	r := machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32), CommandSHA256: strings.Repeat("c", 64), Cause: hostruntime.FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}}
	raw, _ := json.Marshal(r)
	want := `{"version":1,"checkpoint_id":"` + strings.Repeat("a", 32) + `","operation_id":"` + strings.Repeat("b", 32) + `","command_sha256":"` + strings.Repeat("c", 64) + `","cause":{"version":1,"stage":"guest_ready","class":"deadline_exceeded"}}`
	if string(raw) != want {
		t.Fatalf("ordinary wire form changed:\n%s\n%s", raw, want)
	}
}
