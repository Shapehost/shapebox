package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

func TestResumeRetirementDeliveryRecovery(t *testing.T) {
	for _, mode := range []string{"lost_helper_reply", "expired_preparation", "wrong_prepare_scope", "wrong_execution_scope"} {
		t.Run(mode, func(t *testing.T) {
			s := retirementNodeFixture(t)
			q := s.ResumeRetirement.Command
			if mode == "expired_preparation" {
				q.IssuedAt = q.Resume.IssuedAt
				s.ResumeRetirement.Command = q
				s.SHA256 = q.SHA256()
				old := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: q.IssuedAt, ExpiresAt: q.IssuedAt.Add(time.Nanosecond)}
				prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: old.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: old.IssuedAt, ExpiresAt: old.ExpiresAt}
				s.Intent = true
				s.ResumeRetirement.Request = &old
				s.ResumeRetirement.Preparation = &prep
				s.ResumeRetirement.ExecutionIntent = true
			}
			if !s.valid() {
				t.Fatal("invalid initial fixture")
			}
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, err := signer.SignCheckpoint(scope, hash, q.Resume.Manifest.Source.NodeID, q.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if err != nil {
					t.Error(err)
				}
				return g
			}
			prepareCalls, executeCalls, lookupCalls, completions := 0, 0, 0, 0
			var durable *hostruntime.CheckpointResumeRetirementResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/resume-retirement-prepare-authorize":
					request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
					scope := executiongrant.CheckpointResumeRetirementPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.CheckpointResumeRetirementScope
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/resume-retirement-authorize":
					var execution hostruntime.CheckpointResumeRetirementExecution
					if err := json.NewDecoder(r.Body).Decode(&execution); err != nil {
						t.Error(err)
					}
					scope := executiongrant.CheckpointResumeRetirementScope
					if mode == "wrong_execution_scope" {
						scope = executiongrant.CheckpointResumeRetirementPrepareScope
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(scope, execution.SHA256(), now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/resume-retirement-complete":
					completions++
					var got hostruntime.CheckpointResumeRetirementResult
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					if durable == nil || got.SHA256() != durable.SHA256() {
						t.Error("changed durable result")
					}
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: q.Resume.Manifest.Source.NodeID, ResumeRetirementReceipt: &got}})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			lookup := func(context.Context, string, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
				lookupCalls++
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.CheckpointResumeRetirementResult{}, false, nil
			}
			client.SetCheckpointRuntime(CheckpointRuntime{
				ResumeRetirementLookup: lookup,
				ResumeRetirementPrepare: func(_ context.Context, _ string, request hostruntime.CheckpointResumeRetirementPreparationRequest, _ executiongrant.Grant) (hostruntime.CheckpointResumeRetirementPreparation, error) {
					prepareCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if journal.ResumeRetirement.Request == nil || journal.ResumeRetirement.Request.SHA256() != request.SHA256() {
						t.Error("request not durable before preparation")
					}
					if mode == "expired_preparation" && !journal.Intent {
						t.Error("lost uncertain prior intent")
					}
					return hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
				},
				ResumeRetirementExecute: func(_ context.Context, _ string, e hostruntime.CheckpointResumeRetirementExecution, _ executiongrant.Grant) (hostruntime.CheckpointResumeRetirementResult, error) {
					executeCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if !journal.Intent || !journal.ResumeRetirement.ExecutionIntent {
						t.Error("mutation without durable intent")
					}
					result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q, FenceSHA256: q.FenceSHA256(), Preparation: e.Preparation, QuarantineSHA256: e.Preparation.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: time.Now().UTC()}
					durable = &result
					if mode == "lost_helper_reply" {
						return hostruntime.CheckpointResumeRetirementResult{}, errors.New("reply lost after durable helper completion")
					}
					return result, nil
				},
			})
			if err := client.saveCheckpoint(s); err != nil {
				t.Fatal(err)
			}
			err = client.flushResumeRetirement(context.Background(), s)
			if strings.HasPrefix(mode, "wrong_") {
				client.Close()
				if err == nil || executeCalls != 0 || completions != 0 {
					t.Fatal("foreign scope reached mutation/completion", err, executeCalls, completions)
				}
				if mode == "wrong_prepare_scope" && prepareCalls != 0 {
					t.Fatal("foreign scope reached preparation")
				}
				return
			}
			if mode == "lost_helper_reply" {
				if err == nil {
					t.Fatal("lost helper reply hidden")
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				client.SetCheckpointRuntime(CheckpointRuntime{ResumeRetirementLookup: lookup})
				records, readErr := client.readCheckpoints()
				if readErr != nil {
					t.Fatal(readErr)
				}
				pending := records[s.key()]
				if !pending.Intent || pending.ResumeRetirement.Result != nil {
					t.Fatal("uncertain mutation not journaled")
				}
				err = client.flushResumeRetirement(context.Background(), pending)
			}
			defer client.Close()
			if err != nil {
				t.Fatal(err)
			}
			if prepareCalls != 1 || executeCalls != 1 || completions != 1 {
				t.Fatal("repeated mutation", prepareCalls, executeCalls, completions)
			}
			if mode == "lost_helper_reply" && lookupCalls != 2 {
				t.Fatal("missing recovery lookup", lookupCalls)
			}
		})
	}
}

func TestResumeRetirementWorkerPreservesPreparationBudget(t *testing.T) {
	s := retirementNodeFixture(t)
	q := s.ResumeRetirement.Command
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/checkpoints/next" {
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "denied", 403)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: s.CheckpointID, NodeID: q.Resume.Manifest.Source.NodeID, State: "resume_retiring", ResumeRetirementCommand: &q}})
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	called := false
	c.SetCheckpointRuntime(CheckpointRuntime{ResumeRetirementLookup: func(ctx context.Context, _ string, _ hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
		called = true
		deadline, ok := ctx.Deadline()
		remaining := time.Until(deadline)
		if !ok || remaining <= executiongrant.CheckpointResumeRetirementPrepareMaxLifetime || remaining > executiongrant.CheckpointResumeRetirementPrepareMaxLifetime+100*time.Second {
			t.Error("worker truncated preparation budget", remaining)
		}
		cancel()
		return hostruntime.CheckpointResumeRetirementResult{}, false, context.Canceled
	}})
	c.RunCheckpointWorker(ctx, nil)
	if !called {
		t.Fatal("retirement not delivered")
	}
}
