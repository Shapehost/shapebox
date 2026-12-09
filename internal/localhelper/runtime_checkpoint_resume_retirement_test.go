package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type retirementDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *retirementDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func retirementHelperCommand() hostruntime.CheckpointResumeRetirementCommand {
	_, abort := helperPrelaunchFixture()
	resume := abort.Resume.ResumeIdentity()
	return hostruntime.CheckpointResumeRetirementCommand{Version: 1, OperationID: strings.Repeat("e", 32), HistoricalHelperSHA256: strings.Repeat("1", 64), HistoricalProvenanceSHA256: strings.Repeat("2", 64), Resume: abort.Resume, ExpectedOwnership: checkpoint.Ownership{Version: 1, CheckpointID: abort.Resume.Manifest.CheckpointID, ManifestSHA256: abort.Resume.ManifestSHA256, Revision: 2, Phase: "resume_claimed", SourceExit: &abort.Refusal.SourceExit, Resume: &resume}, IssuedAt: time.Now().UTC()}
}

type retirementHelperFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *retirementHelperFake) PrepareCheckpointResumeRetirement(_ context.Context, q hostruntime.CheckpointResumeRetirementPreparationRequest) (hostruntime.CheckpointResumeRetirementPreparation, error) {
	f.calls++
	p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *retirementHelperFake) RetireCheckpointResume(_ context.Context, q hostruntime.CheckpointResumeRetirementExecution) (hostruntime.CheckpointResumeRetirementResult, error) {
	f.calls++
	r := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: q.Preparation, QuarantineSHA256: q.Preparation.InventorySHA256, RetainedDiskMiB: 64, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	return r, nil
}
func (f *retirementHelperFake) LookupCheckpointResumeRetirement(context.Context, hostruntime.CheckpointResumeRetirementCommand) (hostruntime.CheckpointResumeRetirementResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointResumeRetirementResult{}, false, nil
}

func TestResumeRetirementHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"resume-retirement-prepare", "resume-retirement"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := retirementHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
				x := hostruntime.CheckpointResumeRetirementExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.CheckpointResumeRetirementPrepareScope, q.SHA256()
				if action == "resume-retirement" {
					scope, hash = executiongrant.CheckpointResumeRetirementScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "resume-retirement" {
						scope = executiongrant.CheckpointResumeRetirementPrepareScope
					} else {
						scope = executiongrant.CheckpointResumeRetirementScope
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
				node := c.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = checkpointResumeRetirementPrepareRequest{q, grant}
				if action == "resume-retirement" {
					in = checkpointResumeRetirementExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &retirementHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &retirementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "resume-retirement-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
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

type currentRetirementContextKey struct{}
type currentRetirementHelperFake struct {
	retirementHelperFake
	currentCalls int
	public       string
	contextSeen  bool
}

func (f *currentRetirementHelperFake) PrepareCheckpointResumeRetirementWithProvenance(ctx context.Context, q hostruntime.CheckpointResumeRetirementPreparationRequest, public string, policy hostruntime.PolicyObserver) (hostruntime.CheckpointResumeRetirementPreparation, error) {
	f.currentCalls++
	f.public = public
	f.contextSeen = ctx.Value(currentRetirementContextKey{}) == "helper"
	if policy == nil {
		return hostruntime.CheckpointResumeRetirementPreparation{}, hostruntime.ErrInvalid
	}
	value, err := policy(ctx, strings.Repeat("a", 64))
	if err != nil || value != "configured-policy" {
		return hostruntime.CheckpointResumeRetirementPreparation{}, hostruntime.ErrInvalid
	}
	return f.retirementHelperFake.PrepareCheckpointResumeRetirement(ctx, q)
}
func TestCurrentRetirementUsesHelperOwnedProvenanceContext(t *testing.T) {
	for _, kind := range []string{"valid", "missing-context", "missing-policy", "wrong-scope", "historical"} {
		t.Run(kind, func(t *testing.T) {
			c := retirementHelperCommand()
			now := time.Now().UTC()
			q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointResumeRetirementPrepareScope
			if kind == "wrong-scope" {
				scope = executiongrant.CheckpointResumeRetirementScope
			}
			grant, err := signer.SignCheckpoint(scope, q.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			fake := &currentRetirementHelperFake{}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, transitionContext: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, currentRetirementContextKey{}, "helper")
			}, transitionPolicy: func(context.Context, string) (string, error) { return "configured-policy", nil }}
			if kind == "missing-context" {
				h.transitionContext = nil
			}
			if kind == "missing-policy" {
				h.transitionPolicy = nil
			}
			if kind == "historical" {
				h.historicalGeneration = c.Resume.Identity.NodeGenerationSHA256
			}
			raw, _ := json.Marshal(checkpointResumeRetirementPrepareRequest{q, grant})
			request := httptest.NewRequest("POST", checkpointPrefix+"resume-retirement-prepare", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			w := &retirementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			h.ServeHTTP(w, request)
			if kind == "valid" {
				if w.Code != 200 || fake.currentCalls != 1 || !fake.contextSeen || fake.public != signer.PublicKey() {
					t.Fatal(w.Code, w.Body.String(), fake)
				}
			} else if kind == "historical" {
				if w.Code != 200 || fake.currentCalls != 0 || fake.calls != 1 {
					t.Fatal("historical route changed", w.Code, fake)
				}
			} else if w.Code == 200 || fake.currentCalls != 0 || fake.calls != 0 {
				t.Fatal("untrusted context reached manager", w.Code, fake)
			}
		})
	}
}
