package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func preparationFixture(t *testing.T) (RebootRetirementExecution, RebootRecoveryPolicy, *executiongrant.Signer, GenerationObservation) {
	t.Helper()
	g, c, _ := rebootFixture()
	now := time.Now().UTC().Add(-time.Minute)
	c.IssuedAt = now
	c.Registration.IssuedAt = now
	c.Registration.ExpiresAt = now.Add(10 * time.Minute)
	c.RegistrationSHA256 = c.Registration.SHA256()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	// The read-only authority remains valid after a legacy mutation grant would
	// already have expired; readiness still requires a new short grant.
	issued := time.Now().UTC().Add(-35 * time.Second)
	grant, e := signer.SignRebootPreparation(c.SHA256For(g), c.Registration.NodeID, c.Registration.CurrentGenerationSHA256, c.OperationID, issued, issued.Add(120*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	p := RebootRecoveryPolicy{StateDirectory: "/registry", StateDirectoryIdentity: ObjectIdentity{99, 99}, NodeID: c.Registration.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{c.Registration.Root.AllowedParent.Path}}
	current := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: c.Registration.CurrentGeneration, SHA256: c.Registration.CurrentGenerationSHA256}
	return RebootRetirementExecution{c, g, grant}, p, signer, current
}
func fakePreparationExecutor(t *testing.T, held, published *atomic.Bool) func(context.Context, RebootRecoveryPolicy, RebootRetirementExecution, func(context.Context) (GenerationObservation, error), func(string, string), *rebootPreparationHandoff) (RebootRetirementResult, error) {
	return func(ctx context.Context, p RebootRecoveryPolicy, in RebootRetirementExecution, observe func(context.Context) (GenerationObservation, error), _ func(string, string), h *rebootPreparationHandoff) (RebootRetirementResult, error) {
		var empty RebootRetirementResult
		current, e := observe(ctx)
		if e != nil {
			return empty, e
		}
		if e = p.authorizeScope(in.Command, in.Graph, in.Grant, current, time.Now().UTC(), executiongrant.RebootPreparationScope, in.Command.SHA256For(in.Graph)); e != nil {
			return empty, e
		}
		held.Store(true)
		defer held.Store(false)
		check, e := h.ready(ctx, current)
		if e != nil {
			return empty, e
		}
		if !held.Load() {
			t.Error("lost held observation")
		}
		if e = check(current, time.Now().UTC()); e != nil {
			return empty, e
		}
		published.Store(true)
		return RebootRetirementResult{}, nil
	}
}
func TestRebootPreparedSessionSingleUseAndScopeSeparation(t *testing.T) {
	in, p, signer, current := preparationFixture(t)
	var held, published atomic.Bool
	m := NewRebootPreparationManager(context.Background(), p, func(context.Context) (GenerationObservation, error) { return current, nil })
	defer m.Close()
	m.execute = fakePreparationExecutor(t, &held, &published)
	prepared, e := m.Prepare(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	if !held.Load() || published.Load() {
		t.Fatal("preparation did not retain exclusive read-only state")
	}
	if _, e = m.Prepare(context.Background(), in); !errors.Is(e, ErrBusy) {
		t.Fatal("concurrent inventory admitted", e)
	}
	if _, e = m.Commit(context.Background(), RebootPreparedCommit{prepared, in.Grant}); e == nil {
		t.Fatal("preparation grant permitted publication")
	}
	if published.Load() {
		t.Fatal("invalid authority wrote journal")
	}
	until := prepared.ExpiresAt
	now := time.Now().UTC()
	grant, e := signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), p.NodeID, current.SHA256, in.Command.OperationID, now, until)
	if e != nil {
		t.Fatal(e)
	}
	altered := prepared
	altered.Nonce = strings.Repeat("1", 32)
	if _, e = m.Commit(context.Background(), RebootPreparedCommit{altered, grant}); e == nil {
		t.Fatal("foreign session accepted")
	}
	if _, e = m.Commit(context.Background(), RebootPreparedCommit{prepared, grant}); e != nil {
		t.Fatal(e)
	}
	if held.Load() || !published.Load() {
		t.Fatal("commit state incorrect")
	}
	if _, e = m.Commit(context.Background(), RebootPreparedCommit{prepared, grant}); e == nil {
		t.Fatal("session reused")
	}
	if p.authorize(in.Command, in.Graph, grant, current, now) == nil {
		t.Fatal("prepared authority accepted by one-shot")
	}
}
func TestRebootPreparedSessionExpiryAndCloseNeverPublish(t *testing.T) {
	for _, mode := range []string{"expire", "close"} {
		t.Run(mode, func(t *testing.T) {
			in, p, signer, current := preparationFixture(t)
			var held, published atomic.Bool
			if mode == "expire" {
				now := time.Now().UTC()
				var e error
				in.Grant, e = signer.SignRebootPreparation(in.Command.SHA256For(in.Graph), p.NodeID, current.SHA256, in.Command.OperationID, now, now.Add(150*time.Millisecond))
				if e != nil {
					t.Fatal(e)
				}
			}
			m := NewRebootPreparationManager(context.Background(), p, func(context.Context) (GenerationObservation, error) { return current, nil })
			m.execute = fakePreparationExecutor(t, &held, &published)
			if _, e := m.Prepare(context.Background(), in); e != nil {
				t.Fatal(e)
			}
			m.mu.Lock()
			s := m.active
			m.mu.Unlock()
			if mode == "close" {
				m.Close()
			} else {
				select {
				case <-s.done:
				case <-time.After(time.Second):
					t.Fatal("expiry did not release locks")
				}
				m.Close()
			}
			if held.Load() || published.Load() {
				t.Fatal("canceled preparation mutated or retained locks")
			}
		})
	}
}
func TestRebootPreparedCancellationDuringInventory(t *testing.T) {
	in, p, _, current := preparationFixture(t)
	entered := make(chan struct{})
	released := make(chan struct{})
	m := NewRebootPreparationManager(context.Background(), p, func(context.Context) (GenerationObservation, error) { return current, nil })
	defer m.Close()
	m.execute = func(ctx context.Context, _ RebootRecoveryPolicy, _ RebootRetirementExecution, _ func(context.Context) (GenerationObservation, error), _ func(string, string), _ *rebootPreparationHandoff) (RebootRetirementResult, error) {
		close(entered)
		<-ctx.Done()
		close(released)
		return RebootRetirementResult{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := m.Prepare(ctx, in); done <- e }()
	<-entered
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("inventory cancellation lost")
	}
}

func TestRebootPreparedConcurrentCommitHasOneWinner(t *testing.T) {
	in, p, signer, current := preparationFixture(t)
	var held, published atomic.Bool
	m := NewRebootPreparationManager(context.Background(), p, func(context.Context) (GenerationObservation, error) { return current, nil })
	defer m.Close()
	m.execute = fakePreparationExecutor(t, &held, &published)
	prepared, e := m.Prepare(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), p.NodeID, current.SHA256, in.Command.OperationID, time.Now().UTC(), prepared.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, e := m.Commit(context.Background(), RebootPreparedCommit{prepared, grant})
			results <- e
		}()
	}
	close(start)
	wins := 0
	for i := 0; i < 2; i++ {
		if <-results == nil {
			wins++
		}
	}
	if wins != 1 || !published.Load() {
		t.Fatal("commit not single-use", wins)
	}
}
