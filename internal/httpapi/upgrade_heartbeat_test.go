package httpapi

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestHeartbeatHandleConcurrency(t *testing.T) {
	var p auth.Principal
	p.User.ID = hex32a
	p.User.PlatformAdmin = true
	p.SessionID = strings.Repeat("3", 32)
	p.ExpiresAt = time.Now().Add(time.Hour)
	parsed, ok := upgradegrant.ParseCoordinationRegistration([]byte(authzHeartbeatRegistration))
	if !ok {
		t.Fatal("fixture")
	}
	a := parsed.Forward
	r := upgradegrant.RollbackHeartbeatRegistration{Node: a.Node, Certificate: a.Certificate, Expires: a.Expires, Sequence: 2, Generation: a.Generation, SourceGeneration: a.SourceGeneration, Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: hex64a, PlanSHA256: a.Pending.Plan, AuthorizationSHA256: a.Pending.Authorization}, IssuerHeadSHA256: hex64a, RollbackIntentSHA256: hex64a, Intent: a.Intent, RollbackIntent: a.Intent.Add(time.Second)}
	request := upgradegrant.CoordinationRegistration{Rollback: &r}
	registry := new(heartbeatRegistry)
	id, s := registry.reserve(p, request)
	if s == nil {
		t.Fatal("missing reservation")
	}
	poll := upgradegrant.CoordinationPoll{ID: id, Invocation: strings.Repeat("4", 32)}
	if registry.claim(p, r.Node, poll) != nil {
		t.Fatal("poll during registration")
	}
	registry.finish(id, s, true)
	var wg sync.WaitGroup
	var winners atomic.Int32
	for range 16 {
		wg.Go(func() {
			if registry.claim(p, r.Node, poll) != nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("poll overlap", winners.Load())
	}
	registry.finish(id, s, true)
	other := poll
	other.Invocation = strings.Repeat("5", 32)
	if registry.claim(p, r.Node, other) != nil || registry.claim(p, strings.Repeat("6", 32), poll) != nil {
		t.Fatal("changed restart or node")
	}
	if registry.claim(p, r.Node, poll) != s {
		t.Fatal("lost original restart")
	}
	registry.finish(id, s, true)
	s.until = time.Now().Add(-time.Second)
	if registry.claim(p, r.Node, poll) != nil {
		t.Fatal("expired handle")
	}
	next, slot := registry.reserve(p, request)
	if slot == nil || next == id || len(registry.slots) != 1 {
		t.Fatal("expired handle retained")
	}
	registry.finish(next, slot, false)
	if len(registry.slots) != 0 {
		t.Fatal("uncertain outcome retained")
	}
}
