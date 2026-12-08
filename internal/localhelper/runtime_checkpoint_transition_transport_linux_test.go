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

func TestTransitionTerminalUnixTransport(t *testing.T) {
	c := transitiontest.Terminal()
	now := time.Now().UTC()
	q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	sign := func(scope, hash string, until time.Time) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, until)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fake := &transitionTerminalHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, handler)
	p, e := PrepareTransitionTerminal(context.Background(), socket, q, sign(executiongrant.CheckpointTransitionTerminalPrepareScope, q.SHA256(), q.ExpiresAt))
	if e != nil {
		t.Fatal(e)
	}
	x := hostruntime.TransitionTerminalExecution{Command: c, Preparation: p}
	g := sign(executiongrant.CheckpointTransitionTerminalScope, x.SHA256(), now.Add(25*time.Second))
	result, e := ExecuteTransitionTerminal(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	if _, _, e = LookupTransitionTerminal(context.Background(), socket, c); e != nil {
		t.Fatal("lookup", e)
	}
	calls := fake.calls
	if _, e = ExecuteTransitionTerminal(context.Background(), socket, x, sign(executiongrant.CheckpointTransitionTerminalPrepareScope, x.SHA256(), q.ExpiresAt)); e == nil || fake.calls != calls {
		t.Fatal("wrong scope crossed Unix helper")
	}
}

func TestTransitionDisposalUnixTransport(t *testing.T) {
	c := transitiontest.Disposal()
	now := time.Now().UTC()
	q := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	sign := func(scope, hash string, until time.Time) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, until)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fake := &transitionDisposalHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Retirement.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, handler)
	p, e := PrepareTransitionDisposal(context.Background(), socket, q, sign(executiongrant.CheckpointTransitionDisposalPrepareScope, q.SHA256(), q.ExpiresAt))
	if e != nil {
		t.Fatal(e)
	}
	x := hostruntime.TransitionDisposalExecution{Command: c, Preparation: p}
	g := sign(executiongrant.CheckpointTransitionDisposalScope, x.SHA256(), now.Add(25*time.Second))
	result, e := DisposeTransitionCopy(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	if _, _, e = LookupTransitionDisposal(context.Background(), socket, c); e != nil {
		t.Fatal("lookup", e)
	}
	calls := fake.calls
	if _, e = DisposeTransitionCopy(context.Background(), socket, x, sign(executiongrant.CheckpointTransitionDisposalPrepareScope, x.SHA256(), q.ExpiresAt)); e == nil || fake.calls != calls {
		t.Fatal("wrong scope crossed Unix helper")
	}
}

func TestTransitionAmbiguousDisposalUnixTransport(t *testing.T) {
	c := transitiontest.AmbiguousDisposal()
	now := time.Now().UTC()
	q := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	sign := func(scope, hash string, until time.Time) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, now, until)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fake := &transitionAmbiguousDisposalHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, handler)
	p, e := PrepareTransitionAmbiguousDisposal(context.Background(), socket, q, sign(executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, q.SHA256(), q.ExpiresAt))
	if e != nil {
		t.Fatal(e)
	}
	x := hostruntime.TransitionAmbiguousDisposalExecution{Command: c, Preparation: p}
	g := sign(executiongrant.CheckpointTransitionAmbiguousDisposalScope, x.SHA256(), now.Add(25*time.Second))
	result, e := DisposeTransitionAmbiguousCopy(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	if _, _, e = LookupTransitionAmbiguousDisposal(context.Background(), socket, c); e != nil {
		t.Fatal("lookup", e)
	}
	calls := fake.calls
	if _, e = DisposeTransitionAmbiguousCopy(context.Background(), socket, x, sign(executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, x.SHA256(), q.ExpiresAt)); e == nil || fake.calls != calls {
		t.Fatal("wrong scope crossed Unix helper")
	}
}

func TestTransitionPredecessorDisposalUnixTransport(t *testing.T) {
	c := transitiontest.PredecessorDisposal()
	now := time.Now().UTC()
	q := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	sign := func(scope, hash string, until time.Time) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, c.Transition.Manifest.Source.NodeID, c.Transition.Identity.NodeGenerationSHA256, c.OperationID, now, until)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fake := &transitionPredecessorDisposalHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Transition.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, handler)
	p, e := PrepareTransitionPredecessorDisposal(context.Background(), socket, q, sign(executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, q.SHA256(), q.ExpiresAt))
	if e != nil {
		t.Fatal(e)
	}
	x := hostruntime.TransitionPredecessorDisposalExecution{Command: c, Preparation: p}
	g := sign(executiongrant.CheckpointTransitionPredecessorDisposalScope, x.SHA256(), now.Add(25*time.Second))
	result, e := DisposeTransitionPredecessorCopy(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	if _, _, e = LookupTransitionPredecessorDisposal(context.Background(), socket, c); e != nil {
		t.Fatal("lookup", e)
	}
	calls := fake.calls
	if _, e = DisposeTransitionPredecessorCopy(context.Background(), socket, x, sign(executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, x.SHA256(), q.ExpiresAt)); e == nil || fake.calls != calls {
		t.Fatal("wrong scope crossed Unix helper")
	}
}

func TestTransitionAmbiguousUnixTransport(t *testing.T) {
	c := transitiontest.AmbiguousDisposal().Retirement.Command
	now := time.Now().UTC()
	q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	sign := func(scope, hash string, until time.Time) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, c.Execution.Request.Command.Manifest.Source.NodeID, c.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, now, until)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	fake := &transitionAmbiguousHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Execution.Request.Command.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, handler)
	p, e := PrepareTransitionAmbiguous(context.Background(), socket, q, sign(executiongrant.CheckpointTransitionAmbiguousPrepareScope, q.SHA256(), q.ExpiresAt))
	if e != nil {
		t.Fatal(e)
	}
	x := hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: p}
	g := sign(executiongrant.CheckpointTransitionAmbiguousScope, x.SHA256(), now.Add(25*time.Second))
	result, e := ExecuteTransitionAmbiguous(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	if _, _, e = LookupTransitionAmbiguous(context.Background(), socket, c); e != nil {
		t.Fatal("lookup", e)
	}
	calls := fake.calls
	if _, e = ExecuteTransitionAmbiguous(context.Background(), socket, x, sign(executiongrant.CheckpointTransitionAmbiguousPrepareScope, x.SHA256(), q.ExpiresAt)); e == nil || fake.calls != calls {
		t.Fatal("wrong scope crossed Unix helper")
	}
}

func TestTransitionCleanupUnixTransport(t *testing.T) {
	c := transitiontest.LargeCleanup()
	now := time.Now().UTC()
	x := hostruntime.TransitionCleanupExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("c", 32), IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionCleanupScope, x.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, x.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	fake := &transitionCleanupHelperFake{}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, h)
	result, e := CleanupTransitionCheckpoint(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	got, found, e := LookupTransitionCheckpointCleanup(context.Background(), socket, c)
	if e != nil || !found || !got.ValidFor(c) {
		t.Fatal("lookup", found, e)
	}
}

func TestTransitionCollectUnixTransport(t *testing.T) {
	c := transitiontest.LargeCollect()
	now := time.Now().UTC()
	x := hostruntime.TransitionCollectExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("c", 32), IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionCollectScope, x.SHA256(), c.Resume.Command.Manifest.Source.NodeID, c.Resume.Command.Identity.NodeGenerationSHA256, c.OperationID, now, x.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	fake := &transitionCollectHelperFake{}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Command.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, h)
	result, e := CollectTransitionCheckpoint(context.Background(), socket, x, g)
	if e != nil || !x.AcceptsResult(result) {
		t.Fatal("execution", e)
	}
	got, found, e := LookupTransitionCheckpointCollect(context.Background(), socket, c)
	if e != nil || !found || !got.ValidFor(c) {
		t.Fatal("lookup", found, e)
	}
}

func TestTransitionObservationUnixTransport(t *testing.T) {
	q := transitiontest.Observation(time.Now().UTC())
	c := q.Resume.Command
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionOwnershipObservationScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, q.IssuedAt, q.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	fake := &transitionObservationHelperFake{signer: signer}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
	socket := fakeUnixHelper(t, h)
	result, e := ObserveTransitionOwnership(context.Background(), socket, q, g)
	if e != nil || !result.ValidForIssuer(q, signer.PublicKey()) {
		t.Fatal("observation", e)
	}
}
