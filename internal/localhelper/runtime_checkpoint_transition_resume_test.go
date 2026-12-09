package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type transitionResumeFake struct {
	runtimeFake
	calls       int
	result      hostruntime.TransitionResumeResult
	contextSeen bool
	public      string
}
type transitionContextTestKey struct{}

func (f *transitionResumeFake) PrepareTransitionResume(ctx context.Context, q hostruntime.TransitionResumePreparationRequest, public string, policy hostruntime.PolicyObserver) (hostruntime.TransitionResumePreparation, error) {
	f.calls++
	f.contextSeen = ctx.Value(transitionContextTestKey{}) == true
	f.public = public
	if _, e := policy(ctx, strings.Repeat("a", 64)); e != nil {
		return hostruntime.TransitionResumePreparation{}, e
	}
	return resumePreparation(q), nil
}
func resumeHash(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func resumePreparation(q hostruntime.TransitionResumePreparationRequest) hostruntime.TransitionResumePreparation {
	e := q.Command.Evidence
	return hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("c", 32), SourceProvenanceSHA256: e.Source.ProvenanceSHA256, TargetProvenanceSHA256: e.Target.ProvenanceSHA256, CurrentRootSHA256: resumeHash(e.Target.Root), CurrentLaneSHA256: resumeHash(e.Target.Qualification), PayloadInventorySHA256: strings.Repeat("d", 64), PreparedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
}
func (f *transitionResumeFake) ExecuteTransitionResume(_ context.Context, a hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
	f.calls++
	r := f.result
	r.ExecutionSHA256 = a.Execution.SHA256()
	r.Status.StartedAt = time.Now().UTC()
	r.CompletedAt = r.Status.StartedAt
	return r, nil
}
func (f *transitionResumeFake) LookupTransitionResume(_ context.Context, c hostruntime.TransitionResumeCommand, public string) (hostruntime.TransitionResumeResult, bool, error) {
	f.calls++
	f.public = public
	return f.result, true, nil
}
func TestTransitionResumeHelperAuthority(t *testing.T) {
	for _, mode := range []string{"prepare", "execute", "lookup", "wrong_node", "wrong_signature", "wrong_generation", "historical_launch", "missing_policy", "missing_context", "historical_lookup", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			collect, _ := transitiontest.Collect()
			c := collect.Resume.Command
			now := time.Now().UTC()
			q := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			g, _ := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, q.IssuedAt, q.ExpiresAt)
			fake := &transitionResumeFake{result: collect.Resume}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: c.Evidence.Target.Qualification, SHA256: c.Identity.NodeGenerationSHA256}, nil
			}, transitionPolicy: func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }, transitionContext: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, transitionContextTestKey{}, true)
			}}
			path := checkpointPrefix + "transition-resume-prepare"
			var input any = transitionResumePrepareRequest{q, g}
			want := 200
			switch mode {
			case "execute":
				p := resumePreparation(q)
				e := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
				grant, _ := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, p.PreparedAt, p.PreparedAt.Add(20*time.Second))
				input = hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
				path = checkpointPrefix + "transition-resume"
			case "lookup", "historical_lookup":
				path = checkpointPrefix + "transition-resume-lookup"
				input = c
				if mode == "historical_lookup" {
					h.historicalGeneration = c.Identity.NodeGenerationSHA256
					h.generation = nil
				}
			case "wrong_node":
				h.trust.NodeID = "foreign"
				want = 403
			case "wrong_signature":
				g.Signature = "invalid"
				input = transitionResumePrepareRequest{q, g}
				want = 403
			case "wrong_generation":
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) {
					return hostruntime.GenerationObservation{}, nil
				}
				want = 403
			case "historical_launch":
				h.historicalGeneration = c.Identity.NodeGenerationSHA256
				want = 403
			case "missing_policy":
				h.transitionPolicy = nil
				want = 403
			case "missing_context":
				h.transitionContext = nil
				want = 403
			case "noncanonical":
				path += "?force=1"
				want = 400
			}
			raw, _ := json.Marshal(input)
			r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.serveTransitionResume(w, r)
			if w.Code != want {
				t.Fatalf("status%d want%d: %s", w.Code, want, w.Body.String())
			}
			if want != 200 && fake.calls != 0 {
				t.Fatal("denied request crossed backend")
			}
			if mode == "prepare" && (!fake.contextSeen || fake.public != signer.PublicKey()) {
				t.Fatal("helper context/trust not forwarded")
			}
		})
	}
}
