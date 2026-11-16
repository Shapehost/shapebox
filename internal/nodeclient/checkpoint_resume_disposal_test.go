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

func TestResumeDisposalDeliveryRecovery(t *testing.T) {
	for _, mode := range []string{"lost_helper_reply", "expired_preparation", "wrong_prepare_scope", "wrong_execution_scope"} {
		t.Run(mode, func(t *testing.T) {
			s := disposalNodeFixture(t)
			q := s.ResumeDisposal.Command
			if mode == "expired_preparation" {
				q.IssuedAt = q.Retirement.CompletedAt
				s.ResumeDisposal.Command = q
				s.SHA256 = q.SHA256()
				old := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: q.IssuedAt, ExpiresAt: q.IssuedAt.Add(time.Nanosecond)}
				prep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: old.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: old.IssuedAt, ExpiresAt: old.ExpiresAt}
				s.Intent = true
				s.ResumeDisposal.Request = &old
				s.ResumeDisposal.Preparation = &prep
				s.ResumeDisposal.ExecutionIntent = true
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
				g, err := signer.SignCheckpoint(scope, hash, q.Retirement.Command.Resume.Manifest.Source.NodeID, q.Retirement.Command.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if err != nil {
					t.Error(err)
				}
				return g
			}
			prepareCalls, executeCalls, lookupCalls, completions := 0, 0, 0, 0
			var durable *hostruntime.CheckpointResumeDisposalResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/resume-disposal-prepare-authorize":
					request := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
					scope := executiongrant.CheckpointResumeDisposalPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.CheckpointResumeDisposalScope
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/resume-disposal-authorize":
					var execution hostruntime.CheckpointResumeDisposalExecution
					if err := json.NewDecoder(r.Body).Decode(&execution); err != nil {
						t.Error(err)
					}
					scope := executiongrant.CheckpointResumeDisposalScope
					if mode == "wrong_execution_scope" {
						scope = executiongrant.CheckpointResumeDisposalPrepareScope
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(scope, execution.SHA256(), now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/resume-disposal-complete":
					completions++
					var got hostruntime.CheckpointResumeDisposalResult
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					if durable == nil || got.SHA256() != durable.SHA256() {
						t.Error("changed durable result")
					}
					json.NewEncoder(w).Encode(map[string]any{"disposal": machines.ResumeDisposalOperation{OperationID: q.OperationID, CheckpointID: s.CheckpointID, Command: q, Result: &got}})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			lookup := func(context.Context, string, hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error) {
				lookupCalls++
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.CheckpointResumeDisposalResult{}, false, nil
			}
			client.SetCheckpointRuntime(CheckpointRuntime{
				ResumeDisposalLookup: lookup,
				ResumeDisposalPrepare: func(_ context.Context, _ string, request hostruntime.CheckpointResumeDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.CheckpointResumeDisposalPreparation, error) {
					prepareCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if journal.ResumeDisposal.Request == nil || journal.ResumeDisposal.Request.SHA256() != request.SHA256() {
						t.Error("request not durable before preparation")
					}
					if mode == "expired_preparation" && !journal.Intent {
						t.Error("lost uncertain prior intent")
					}
					return hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: request.ExpiresAt}, nil
				},
				ResumeDisposalExecute: func(_ context.Context, _ string, e hostruntime.CheckpointResumeDisposalExecution, _ executiongrant.Grant) (hostruntime.CheckpointResumeDisposalResult, error) {
					executeCalls++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					journal := records[s.key()]
					if !journal.Intent || !journal.ResumeDisposal.ExecutionIntent {
						t.Error("mutation without durable intent")
					}
					result := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q, Preparation: e.Preparation, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
					durable = &result
					if mode == "lost_helper_reply" {
						return hostruntime.CheckpointResumeDisposalResult{}, errors.New("reply lost after durable helper completion")
					}
					return result, nil
				},
			})
			if err := client.saveCheckpoint(s); err != nil {
				t.Fatal(err)
			}
			err = client.flushResumeDisposal(context.Background(), s)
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
				client.SetCheckpointRuntime(CheckpointRuntime{ResumeDisposalLookup: lookup})
				records, readErr := client.readCheckpoints()
				if readErr != nil {
					t.Fatal(readErr)
				}
				pending := records[s.key()]
				if !pending.Intent || pending.ResumeDisposal.Result != nil {
					t.Fatal("uncertain mutation not journaled")
				}
				err = client.flushResumeDisposal(context.Background(), pending)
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

func disposalNodeFixture(t *testing.T) checkpointState {
	old := retirementNodeFixture(t)
	c := old.ResumeRetirement.Command
	c.IssuedAt = c.Resume.IssuedAt
	now := time.Now().UTC().Add(-100 * time.Millisecond)
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: now}
	q := hostruntime.CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("f", 32), Retirement: result, IssuedAt: time.Now().UTC()}
	s := checkpointState{Version: 1, Phase: "resume-disposal", CheckpointID: old.CheckpointID, SHA256: q.SHA256(), ResumeDisposal: &resumeDisposalState{Command: q}}
	if !s.valid() {
		t.Fatal("invalid disposal fixture")
	}
	return s
}

func TestResumeDisposalQueueLostCompletionPreservesOtherLifecycle(t *testing.T) {
	s := disposalNodeFixture(t)
	q := s.ResumeDisposal.Command
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("a", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	result := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q, Preparation: prep, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: now}
	operation := machines.ResumeDisposalOperation{OperationID: q.OperationID, CheckpointID: s.CheckpointID, RetirementOperationID: q.Retirement.Command.OperationID, ResumeOperationID: q.Retirement.Command.Resume.Identity.OperationID, CopyDiskMiB: q.CopyBudgetMiB(), Command: q}
	polls, deliveries, lookups := 0, 0, 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/resume-disposal-next":
			polls++
			json.NewEncoder(w).Encode(map[string]any{"disposal": operation})
		case "/v1/nodes/checkpoints/resume-disposal-complete":
			deliveries++
			if deliveries == 1 {
				http.Error(w, "lost acknowledgement", 503)
				return
			}
			ack := operation
			ack.Result = &result
			json.NewEncoder(w).Encode(map[string]any{"disposal": ack, "replayed": true})
		default:
			t.Error("unexpected authority", r.URL.Path)
			http.Error(w, "denied", 403)
		}
	}))
	c := open()
	c.cfg.HelperSocket = "/fixture"
	command, _ := checkpointLifecycleFixture(t)
	command.CheckpointResume = &q.Retirement.Command.Resume
	old := checkpointState{Version: 1, Phase: "resume", CheckpointID: s.CheckpointID, SHA256: command.CheckpointResume.SHA256(), Resume: &command, Intent: true}
	if err := c.saveCheckpoint(old); err != nil {
		t.Fatal(err)
	}
	c.SetCheckpointRuntime(CheckpointRuntime{ResumeDisposalLookup: func(context.Context, string, hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error) {
		lookups++
		return result, true, nil
	}})
	if err := c.ReconcileResumeDisposals(context.Background()); err == nil {
		t.Fatal("lost acknowledgement hidden")
	}
	c.Close()
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	// Neither another queue poll nor any helper callback is needed after restart.
	if err := c.ReconcileResumeDisposals(context.Background()); err != nil {
		t.Fatal(err)
	}
	records, err := c.readCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if !sameCheckpointJSON(records[old.key()], old) {
		t.Fatal("disposal changed unrelated lifecycle journal")
	}
	if !records[s.key()].Completed || polls != 1 || deliveries != 2 || lookups != 1 {
		t.Fatal("incorrect disposal replay", polls, deliveries, lookups)
	}
}
