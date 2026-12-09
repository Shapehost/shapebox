package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type disposalDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *disposalDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func disposalHelperCommand() hostruntime.CheckpointResumeDisposalCommand {
	c := retirementHelperCommand()
	now := time.Now().UTC()
	request := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: request.ExpiresAt}
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), Preparation: prep, QuarantineSHA256: prep.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: now}
	return hostruntime.CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("1", 32), Retirement: result, IssuedAt: now}
}

type disposalHelperFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *disposalHelperFake) PrepareCheckpointResumeDisposal(_ context.Context, q hostruntime.CheckpointResumeDisposalPreparationRequest) (hostruntime.CheckpointResumeDisposalPreparation, error) {
	f.calls++
	p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *disposalHelperFake) DisposeCheckpointResume(_ context.Context, q hostruntime.CheckpointResumeDisposalExecution) (hostruntime.CheckpointResumeDisposalResult, error) {
	f.calls++
	r := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: q.Preparation, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	return r, nil
}
func (f *disposalHelperFake) LookupCheckpointResumeDisposal(context.Context, hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointResumeDisposalResult{}, false, nil
}

func TestResumeDisposalHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"resume-disposal-prepare", "resume-disposal"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := disposalHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
				x := hostruntime.CheckpointResumeDisposalExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.CheckpointResumeDisposalPrepareScope, q.SHA256()
				if action == "resume-disposal" {
					scope, hash = executiongrant.CheckpointResumeDisposalScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "resume-disposal" {
						scope = executiongrant.CheckpointResumeDisposalPrepareScope
					} else {
						scope = executiongrant.CheckpointResumeDisposalScope
					}
				}
				if kind == "wrong_hash" {
					hash = strings.Repeat("f", 64)
				}
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				issued, expires := now, now.Add(25*time.Second)
				if kind == "expired" {
					issued, expires = now.Add(-20*time.Second), now.Add(-time.Second)
				}
				node := c.Retirement.Command.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = checkpointResumeDisposalPrepareRequest{q, grant}
				if action == "resume-disposal" {
					in = checkpointResumeDisposalExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &disposalHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Retirement.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Retirement.Command.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &disposalDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "resume-disposal-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
					if !response.deadline.Equal(q.ExpiresAt) {
						t.Fatal("preparation response deadline is not signed expiry")
					}
				} else if !response.deadline.IsZero() {
					t.Fatal("ordinary or unauthorized request extended deadline")
				}
				if kind == "valid" || kind == "historical_match" {
					if response.Code != 200 || fake.calls != 1 {
						t.Fatalf("%d %s calls=%d", response.Code, response.Body.String(), fake.calls)
					}
				} else {
					if response.Code == 200 {
						t.Fatal("invalid accepted")
					}
					if kind != "invalid_result" && fake.calls != 0 {
						t.Fatal("unauthorized manager invocation")
					}
				}
			})
		}
	}
}
