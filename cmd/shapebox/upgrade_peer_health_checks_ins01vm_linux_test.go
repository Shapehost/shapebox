//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Synthetic message tests only. These do not sign, open or launch a guest,
// bind a network address, contact a custodian or authorize a transition.
func ins01HealthFixture() upgradegrant.RollbackHeartbeatRegistration {
	now := time.Now().UTC().Truncate(time.Second)
	return upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{3}, Sequence: 2,
		Expires: now.Add(time.Minute), Intent: now.Add(-time.Minute), RollbackIntent: now.Add(-time.Second),
		Generation: strings.Repeat("1", 64), SourceGeneration: strings.Repeat("2", 64),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("3", 64), PlanSHA256: strings.Repeat("4", 64), AuthorizationSHA256: strings.Repeat("5", 64)},
		IssuerHeadSHA256: strings.Repeat("6", 64), RollbackIntentSHA256: strings.Repeat("7", 64),
	}
}

func TestINS01PeerHealthSequence(t *testing.T) {
	scope := ins01Digest([]byte("fixture"))
	frame := func(n int, op string) ins01ArchiveQuestion {
		return ins01ArchiveQuestion{Scope: scope, Operation: op, Number: n, Nonce: [32]byte{byte(n)}}
	}
	s := ins01ArchiveSequence{scope: scope}
	for i, op := range []string{ins01ReadBegin, ins01ReadHealth, ins01ReadHealth, ins01ReadOperator, ins01ReadEnd} {
		if !s.accept(frame(i+1, op)) {
			t.Fatal("valid phase refused")
		}
	}
	if !s.finished || s.failed || s.accept(frame(6, ins01ReadHealth)) {
		t.Fatal("late phase")
	}
	for _, bad := range []ins01ArchiveQuestion{
		{}, frame(1, ins01ReadBegin), frame(2, ins01ReadBegin), frame(2, "publish"),
		frame(2, ins01ReadEnd), frame(3, ins01ReadOperator),
		{scope, ins01ReadHealth, 2, [32]byte{}}, {scope, ins01ReadHealth, 2, [32]byte{1}},
		{ins01Digest(nil), ins01ReadHealth, 2, [32]byte{2}},
	} {
		c := ins01ArchiveSequence{scope: scope}
		if !c.accept(frame(1, ins01ReadBegin)) || c.accept(bad) || c.accept(frame(2, ins01ReadHealth)) || !c.failed {
			t.Fatal("wrong phase or retry")
		}
	}
	for _, op := range []string{ins01ReadHealth, ins01ReadOperator} {
		c := ins01ArchiveSequence{scope: scope}
		if c.accept(frame(1, op)) {
			t.Fatal("missing phase barrier")
		}
		c = ins01ArchiveSequence{scope: scope}
		if !c.accept(frame(1, ins01ReadBegin)) {
			t.Fatal("open")
		}
		for n := range ins01ArchiveQueries {
			if !c.accept(frame(n+2, op)) {
				t.Fatal("early limit")
			}
		}
		if c.accept(frame(ins01ArchiveQueries+2, op)) {
			t.Fatal("limit")
		}
	}
}

func TestINS01PeerHealthTypedReply(t *testing.T) {
	r := ins01HealthFixture()
	c := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: strings.Repeat("b", 32), AcceptedAt: time.Now().UTC()}
	q := ins01ArchiveQuestion{Scope: ins01Digest(nil), Operation: ins01ReadOperator, Number: 4, Nonce: [32]byte{1}}
	a := ins01ArchiveAnswer{Request: q.stamp(), Operator: &c}
	if !a.valid(q, r) {
		t.Fatal("confirmation reply")
	}
	wrong := r
	wrong.Certificate[0]++
	other := q
	other.Number++
	if a.valid(q, wrong) || a.valid(other, r) {
		t.Fatal("different registration or replay")
	}
	a.Health = ins01Digest([]byte("unrelated"))
	if a.valid(q, r) {
		t.Fatal("combined reply")
	}
	a.Operator = nil
	if a.valid(q, r) {
		t.Fatal("wrong archive role")
	}
	q.Operation = ins01ReadHealth
	a.Request = q.stamp()
	if !a.valid(q, r) {
		t.Fatal("health reply")
	}
	a.Health = strings.Repeat("0", 64)
	if a.valid(q, r) {
		t.Fatal("empty health pin")
	}
	for _, op := range []string{ins01ReadBegin, ins01ReadEnd, "unknown"} {
		q.Operation = op
		a.Request = q.stamp()
		if a.valid(q, r) {
			t.Fatal("payload at barrier")
		}
	}
}

func TestINS01PeerHealthNoFallback(t *testing.T) {
	c := context.Background()
	if ins01HealthActive(c) || ins01HealthActive(nil) {
		t.Fatal("unbounded review")
	}
	step, stop := context.WithTimeout(c, time.Second)
	stop()
	if ins01HealthActive(step) {
		t.Fatal("closed review")
	}
	var link *ins01Link
	if h, e := link.rollbackCustody(step, serviceinstall.INS01ChildChannels{}, ins01HealthFixture(), ins01Digest(nil), time.Now().Add(time.Second)); h != nil || e == nil {
		t.Fatal("unauthenticated handoff")
	}
	var h *ins01RollbackCustody
	if h.withSettlement(step, nil) == nil || h.serveSettlement(step) == nil || h.close() == nil {
		t.Fatal("missing supervisor")
	}
	var v *serviceinstall.INS01RollbackVault
	if v.Freeze(step) == nil || v.Check(step) == nil || v.Close() == nil || v.Released() || v.MatchOperator(step, upgradegrant.RollbackHeartbeatConfirmation{}) {
		t.Fatal("missing authority")
	}
}
