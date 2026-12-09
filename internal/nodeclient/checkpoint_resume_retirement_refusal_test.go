package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// CKP-103: a failed retirement preparation settles the admitted retirement
// only through a durable helper refusal of exactly this command. A typed
// refusal in the preparation response is adopted directly; any other failure
// gets exactly one refusal lookup. Nothing is adopted once execution
// authority was obtained, and a lost CP ACK replays the journaled refusal
// without any helper call.
func TestResumeRetirementRefusalSettlesByReceiptAndOneLookup(t *testing.T) {
	for _, mode := range []string{"typed", "typed_replay", "lost", "lost_not_found", "lookup_error", "foreign", "typed_foreign", "rev_s3_helper", "intent", "ack_lost", "ack_foreign", "rev_s3_cp"} {
		t.Run(mode, func(t *testing.T) {
			s := retirementNodeFixture(t)
			q := s.ResumeRetirement.Command
			node := q.Resume.Manifest.Source.NodeID
			if mode == "intent" {
				// An earlier delivery obtained execution authority.
				q.IssuedAt = q.Resume.IssuedAt
				s.ResumeRetirement.Command = q
				s.SHA256 = q.SHA256()
				old := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: q.IssuedAt, ExpiresAt: q.IssuedAt.Add(time.Nanosecond)}
				prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: old.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: old.IssuedAt, ExpiresAt: old.ExpiresAt}
				s.Intent = true
				s.ResumeRetirement.Request = &old
				s.ResumeRetirement.Preparation = &prep
				s.ResumeRetirement.ExecutionIntent = true
				if !s.valid() {
					t.Fatal("intent fixture")
				}
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var issued hostruntime.CheckpointResumeRetirementPreparationRequest
			refusalFor := func(c hostruntime.CheckpointResumeRetirementCommand, request hostruntime.CheckpointResumeRetirementPreparationRequest) hostruntime.CheckpointResumeRetirementRefusal {
				return hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: request.SHA256(), Reason: hostruntime.ResumeRetirementRefusedOwnership, RefusedAt: request.IssuedAt.Add(time.Millisecond)}
			}
			foreign := q
			foreign.OperationID = strings.Repeat("f", 32)
			prepares, lookups, refusals, other := 0, 0, 0, 0
			var posted *hostruntime.CheckpointResumeRetirementRefusal
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/resume-retirement-prepare-authorize":
					issued = hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
					g, err := signer.SignCheckpoint(executiongrant.CheckpointResumeRetirementPrepareScope, issued.SHA256(), node, q.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, issued.ExpiresAt)
					if err != nil {
						t.Error(err)
					}
					json.NewEncoder(w).Encode(map[string]any{"request": issued, "grant": g})
				case "/v1/nodes/checkpoints/resume-retirement-refuse":
					refusals++
					var got hostruntime.CheckpointResumeRetirementRefusal
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					posted = &got
					if mode == "rev_s3_cp" {
						http.Error(w, "not found", 404)
						return
					}
					if mode == "ack_lost" && refusals == 1 {
						http.Error(w, "lost acknowledgement", 503)
						return
					}
					ack := got
					if mode == "ack_foreign" {
						ack.Reason = hostruntime.ResumeRetirementRefusedPolicy
					}
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: node, State: "resuming", ResumeRetirementCommand: &q, ResumeRetirementRefusal: &ack}, "replayed": refusals > 1})
				default:
					other++
					http.Error(w, "unexpected", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			plain := errors.New("helper probe rejected")
			runtime := CheckpointRuntime{
				ResumeRetirementLookup: func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
					return hostruntime.CheckpointResumeRetirementResult{}, false, nil
				},
				ResumeRetirementExecute: func(context.Context, string, hostruntime.CheckpointResumeRetirementExecution, executiongrant.Grant) (hostruntime.CheckpointResumeRetirementResult, error) {
					t.Error("refused retirement executed")
					return hostruntime.CheckpointResumeRetirementResult{}, plain
				},
				ResumeRetirementPrepare: func(_ context.Context, _ string, request hostruntime.CheckpointResumeRetirementPreparationRequest, _ executiongrant.Grant) (hostruntime.CheckpointResumeRetirementPreparation, error) {
					prepares++
					switch mode {
					case "typed", "intent", "ack_lost", "ack_foreign", "rev_s3_cp":
						return hostruntime.CheckpointResumeRetirementPreparation{}, &hostruntime.CheckpointResumeRetirementRefusedError{Refusal: hostruntime.ExecutedReceipt[hostruntime.CheckpointResumeRetirementRefusal]{Result: refusalFor(q, request)}}
					case "typed_replay":
						earlier := request
						earlier.IssuedAt = q.IssuedAt
						earlier.ExpiresAt = q.IssuedAt.Add(time.Second)
						return hostruntime.CheckpointResumeRetirementPreparation{}, &hostruntime.CheckpointResumeRetirementRefusedError{Refusal: hostruntime.ExecutedReceipt[hostruntime.CheckpointResumeRetirementRefusal]{Result: refusalFor(q, earlier)}}
					case "typed_foreign":
						return hostruntime.CheckpointResumeRetirementPreparation{}, &hostruntime.CheckpointResumeRetirementRefusedError{Refusal: hostruntime.ExecutedReceipt[hostruntime.CheckpointResumeRetirementRefusal]{Result: refusalFor(foreign, request)}}
					}
					return hostruntime.CheckpointResumeRetirementPreparation{}, plain
				},
			}
			if mode != "rev_s3_helper" {
				runtime.ResumeRetirementRefusalLookup = func(_ context.Context, _ string, c hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementRefusal, bool, error) {
					lookups++
					if c.SHA256() != q.SHA256() {
						t.Error("lookup of another command")
					}
					switch mode {
					case "lost_not_found":
						return hostruntime.CheckpointResumeRetirementRefusal{}, false, nil
					case "lookup_error":
						return hostruntime.CheckpointResumeRetirementRefusal{}, false, errors.New("lookup unavailable")
					case "foreign":
						return refusalFor(foreign, issued), true, nil
					}
					return refusalFor(q, issued), true, nil
				}
			}
			client.SetCheckpointRuntime(runtime)
			if err := client.saveCheckpoint(s); err != nil {
				t.Fatal(err)
			}
			err := client.flushResumeRetirement(context.Background(), s)
			records, rerr := client.readCheckpoints()
			if rerr != nil {
				t.Fatal(rerr)
			}
			loaded := records[s.key()]
			settled := mode == "typed" || mode == "typed_replay" || mode == "lost"
			adopted := settled || mode == "ack_lost" || mode == "ack_foreign" || mode == "rev_s3_cp"
			if settled != (err == nil) {
				t.Fatalf("flush: %v", err)
			}
			if !settled && !errors.Is(err, plain) && mode != "typed_foreign" && mode != "intent" && mode != "ack_lost" && mode != "ack_foreign" && mode != "rev_s3_cp" {
				t.Fatalf("preparation error not kept: %v", err)
			}
			if (loaded.ResumeRetirement.Refusal != nil) != adopted || loaded.Completed != settled {
				t.Fatalf("journal: refusal=%v completed=%v", loaded.ResumeRetirement.Refusal != nil, loaded.Completed)
			}
			wantLookups := 0
			switch mode {
			case "lost", "lost_not_found", "lookup_error", "foreign":
				wantLookups = 1
			}
			if lookups != wantLookups || prepares != 1 || other != 0 {
				t.Fatalf("lookups=%d prepares=%d other=%d", lookups, prepares, other)
			}
			if (refusals != 0) != adopted || adopted && posted.SHA256() != loaded.ResumeRetirement.Refusal.SHA256() {
				t.Fatalf("refusal deliveries=%d", refusals)
			}
			if mode != "ack_lost" {
				return
			}
			// Restart: the journaled refusal is a pending result; it is
			// replayed to the CP with no helper call at all.
			client.Close()
			client = open()
			defer client.Close()
			client.cfg.HelperSocket = "/fixture"
			records, rerr = client.readCheckpoints()
			if rerr != nil {
				t.Fatal(rerr)
			}
			loaded = records[s.key()]
			if loaded.result() == nil {
				t.Fatal("journaled refusal is not a pending result")
			}
			if err = client.flushResumeRetirement(context.Background(), loaded); err != nil {
				t.Fatal(err)
			}
			if refusals != 2 || prepares != 1 || lookups != 0 {
				t.Fatal("replay repeated helper work", refusals, prepares, lookups)
			}
			records, _ = client.readCheckpoints()
			if !records[s.key()].Completed {
				t.Fatal("replayed refusal not completed")
			}
		})
	}
}

func TestResumeRetirementRefusalJournalBindings(t *testing.T) {
	s := retirementNodeFixture(t)
	c := s.ResumeRetirement.Command
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: request.SHA256(), Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: now}
	s.ResumeRetirement.Request = &request
	s.ResumeRetirement.Refusal = &refusal
	if !s.valid() {
		t.Fatal("refusal journal rejected")
	}
	done := s
	done.Completed = true
	if !done.valid() {
		t.Fatal("settled refusal journal rejected")
	}
	for _, mutation := range []string{"with_intent", "with_execution_intent", "with_result", "foreign_command", "untyped_reason"} {
		t.Run(mutation, func(t *testing.T) {
			v := s
			r := *s.ResumeRetirement
			v.ResumeRetirement = &r
			x := refusal
			r.Refusal = &x
			switch mutation {
			case "with_intent":
				v.Intent = true
			case "with_execution_intent":
				v.Intent = true
				r.ExecutionIntent = true
			case "with_result":
				v.Intent = true
				r.Result = &hostruntime.CheckpointResumeRetirementResult{}
			case "foreign_command":
				x.Command.OperationID = strings.Repeat("f", 32)
			case "untyped_reason":
				x.Reason = "timeout"
			}
			if v.valid() {
				t.Fatal("invalid refusal journal accepted")
			}
		})
	}
}

// A journaled refusal whose ACK keeps failing (a REV_S3 control plane does
// not route it) is retried every pass but never blocks the node's other
// pending completions: another checkpoint's durable result is still flushed.
func TestResumeRetirementRefusalNeverBlocksOtherCompletions(t *testing.T) {
	s := retirementNodeFixture(t)
	c := s.ResumeRetirement.Command
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	refusal := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: request.SHA256(), Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: now}
	s.ResumeRetirement.Request = &request
	s.ResumeRetirement.Refusal = &refusal
	command, result := nodeCheckpointFixture()
	other := checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true, SuspendResult: &result}
	if !s.valid() || !other.valid() || s.key() > other.key() {
		t.Fatal("fixture: the refusal must sort before the other pending result")
	}
	refusals, completions := 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/resume-retirement-refuse":
			refusals++
			http.Error(w, `{"error":"invalid_origin"}`, 403)
		case "/v1/nodes/checkpoints/suspend-complete":
			completions++
			http.Error(w, "unavailable", 503)
		case "/v1/nodes/checkpoints/next", "/v1/nodes/checkpoints/cold-next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": nil})
		default:
			t.Error("unexpected", r.URL.Path)
			http.Error(w, "unexpected", 403)
		}
	}))
	client := open()
	defer client.Close()
	client.cfg.HelperSocket = "/fixture"
	for _, record := range []checkpointState{s, other} {
		if err := client.saveCheckpoint(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.ReconcileCheckpoints(context.Background()); err == nil {
		t.Fatal("failed acknowledgements hidden")
	}
	if refusals != 1 || completions != 1 {
		t.Fatalf("refusals=%d completions=%d: a failing refusal blocked another completion", refusals, completions)
	}
	records, err := client.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if r := records[s.key()]; r.Completed || r.ResumeRetirement.Refusal == nil {
		t.Fatal("unacknowledged refusal lost or completed")
	}
}
