//go:build linux

package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"strings"
	"testing"
	"time"
)

func TestTransitionResumeUnixTransport(t *testing.T) {
	collect, _ := transitiontest.Collect()
	c := collect.Resume.Command
	now := time.Now().UTC()
	q := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	fake := &transitionResumeFake{result: collect.Resume}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: c.Evidence.Target.Qualification, SHA256: c.Identity.NodeGenerationSHA256}, nil
	}, transitionPolicy: func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }, transitionContext: func(ctx context.Context) context.Context {
		return context.WithValue(ctx, transitionContextTestKey{}, true)
	}}
	socket := fakeUnixHelper(t, h)
	g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, q.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	p, e := PrepareTransitionResume(context.Background(), socket, q, g)
	if e != nil || !p.ValidFor(q) || !fake.contextSeen {
		t.Fatal("preparation", e)
	}
	x := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
	grant, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, x.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, p.PreparedAt, p.PreparedAt.Add(20*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	a := hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: x, Grant: grant}
	result, e := ExecuteTransitionResume(context.Background(), socket, a)
	if e != nil || !result.ValidForExecution(x) {
		t.Fatal("execution", e)
	}
	fake.result = result
	got, found, e := LookupTransitionResume(context.Background(), socket, c)
	if e != nil || !found || got.SHA256() != result.SHA256() {
		t.Fatal("lookup", found, e)
	}
	calls := fake.calls
	a.Grant = g
	if _, e = ExecuteTransitionResume(context.Background(), socket, a); e == nil || fake.calls != calls {
		t.Fatal("wrong scope reached execution")
	}
}
