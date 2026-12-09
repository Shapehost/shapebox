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

type causedRejection struct {
	cause hostruntime.FailureCause
	ok    bool
}

func (e *causedRejection) Error() string { return "helper probe rejected" }
func (e *causedRejection) FailureCause() (hostruntime.FailureCause, bool) {
	return e.cause, e.ok
}

// CKP-12: a failed resume delivery journals the helper's typed cause on the
// node and reports it to the CP once, then fails with the original error;
// nothing is retried. A cause-less helper (REV_S3) and a CP without the route
// (REV_S3) keep the delivery's behavior unchanged.
func TestCheckpointResumeFailureCauseJournaledAndReported(t *testing.T) {
	cause := hostruntime.FailureCause{Version: 1, Stage: "network_rebind", Class: "unknown", Errno: 22, ErrnoName: "EINVAL", Message: "restore gate guest route: ip exit 2"}
	for _, tc := range []struct {
		name       string
		helper     error
		cpStatus   int
		cpBody     string
		reports    int
		journal    string
		reportLine string
	}{
		{"typed", &causedRejection{cause: cause, ok: true}, 200, "", 1, `"stage":"network_rebind"`, `"outcome":"recorded"}`},
		{"rev_s3 helper", errors.New("helper probe rejected"), 200, "", 0, `"cause":"unavailable"`, ""},
		{"invalid cause", &causedRejection{cause: hostruntime.FailureCause{Version: 1, Stage: "GUEST", Class: "unknown"}, ok: true}, 200, "", 0, `"cause":"unavailable"`, ""},
		// A REV_S3 CP does not route the path; its browser router refuses
		// the Origin-less POST (#663 review).
		{"rev_s3 cp", &causedRejection{cause: cause, ok: true}, 403, `{"error":"invalid_origin"}`, 1, `"message":"restore gate guest route: ip exit 2"`, `"outcome":"not_recorded","status":403`},
		{"cp without store", &causedRejection{cause: cause, ok: true}, 404, `{"error":"not_found"}`, 1, `"errno":22`, `"outcome":"unsupported","status":404`},
		{"cp refuses", &causedRejection{cause: cause, ok: true}, 409, `{"error":"conflict"}`, 1, `"errno_name":"EINVAL"`, `"outcome":"not_recorded","status":409`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command, _ := checkpointLifecycleFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var reports []machines.CheckpointResumeFailureReport
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/resume-authorize":
					now := time.Now().UTC()
					d := command.CheckpointResume
					grant, _ := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, d.SHA256(), d.Manifest.Source.NodeID, d.Manifest.Source.NodeGenerationSHA256, d.Identity.OperationID, now, now.Add(30*time.Second))
					json.NewEncoder(w).Encode(map[string]any{"grant": grant})
				case "/v1/nodes/commands/ack":
					json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()})
				case "/v1/nodes/checkpoints/resume-failure":
					var in machines.CheckpointResumeFailureReport
					d := json.NewDecoder(r.Body)
					d.DisallowUnknownFields()
					if d.Decode(&in) != nil {
						t.Error("undecodable report")
					}
					reports = append(reports, in)
					if tc.cpStatus != 200 {
						http.Error(w, tc.cpBody, tc.cpStatus)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"recorded": true, "replay": false})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			c := open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			calls := 0
			c.SetCheckpointRuntime(CheckpointRuntime{ResumeLookup: func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error) {
				return hostruntime.ResumeResult{}, false, nil
			}, Resume: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.ResumeResult, error) {
				calls++
				return hostruntime.ResumeResult{}, tc.helper
			}})
			state, err := checkpointAssigned(machines.CheckpointOperation{ID: command.CheckpointResume.Manifest.CheckpointID, NodeID: command.NodeID, State: "resuming", ResumeCommand: &command})
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			defer slog.SetDefault(old)
			err = c.flushCheckpoint(context.Background(), state)
			if !errors.Is(err, tc.helper) || calls != 1 {
				t.Fatalf("delivery outcome changed: %v calls=%d", err, calls)
			}
			if len(reports) != tc.reports {
				t.Fatalf("reports %d, want %d", len(reports), tc.reports)
			}
			if tc.reports == 1 {
				want := machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: command.CheckpointResume.Manifest.CheckpointID, OperationID: command.OperationID, CommandSHA256: command.CheckpointResume.SHA256(), Cause: cause}
				if reports[0] != want {
					t.Fatalf("report\n got %+v\nwant %+v", reports[0], want)
				}
			}
			out := logs.String()
			if !strings.Contains(out, `"msg":"checkpoint_resume_failure_cause"`) || !strings.Contains(out, tc.journal) || !strings.Contains(out, `"operation_id":"`+command.OperationID+`"`) {
				t.Fatalf("journal event missing %s: %s", tc.journal, out)
			}
			if n := strings.Count(out, `"msg":"checkpoint_resume_failure_cause"`); n != 1 {
				t.Fatalf("journal events %d, want exactly one: %s", n, out)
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
