//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01NodeBarrierWorkflow(t *testing.T) {
	for _, tc := range []struct{ first, fault string }{
		{"operator", "none"}, {"verified", "none"},
		{"operator", "cancel"}, {"verified", "cancel"},
		{"operator", "guard"}, {"verified", "guard"},
		{"start", "cancel"}, {"start", "guard"}, {"operator", "final-guard"},
	} {
		t.Run(tc.first+"/"+tc.fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testINS01NodeBarrierWorkflow(t, tc.first, tc.fault)
			})
		})
	}
}

func testINS01NodeBarrierWorkflow(t *testing.T, first, fault string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b := &ins01SupervisorBarrier{start: newINS01StartTurn(), arrived: make(chan struct{}), measured: make(chan struct{})}
	b.qualification = &ins01QualificationTurn{gate: newINS01StartTurn()}
	s := &ins01LaunchSession{barrier: b}
	operator := make(chan struct{})
	closed := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	h := hash([]byte("target"))
	a := upgradegrant.HeartbeatAttempt{Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 23,
		Generation: h, Pending: upgradegrant.Pending{Plan: hash([]byte("plan")), Authorization: hash([]byte("authorization"))}}
	r := upgradegrant.HeartbeatRegistration{HeartbeatAttempt: a, Intent: now, SourceGeneration: hash([]byte("source")), TargetManifest: hash([]byte("manifest")), TargetHelper: h}
	e := machines.UpgradeHeartbeatEvidence{ReviewUntil: now.Add(30 * time.Second), Forward: &r}
	lost := false
	in := INS01ObservationInput{turn: b.start, PlanSHA256: a.Pending.Plan, Protected: func(c context.Context) error {
		if lost {
			return ErrRecoveryRequired
		}
		return c.Err()
	}}
	// Replace only the installed measurements and the operator transport.
	// Use the observer's real cancellation and final-check ordering.
	submits, checks := 0, 0
	observe := func(c context.Context, sample INS01ObservationInput, confirm ins01ForwardSubmit) error {
		if !sample.turn.wait(c, sample.Protected) {
			return ErrRecoveryRequired
		}
		lost = first == "start" && fault == "guard"
		return ins01SubmitObserved(c, e, confirm, func(step context.Context, final bool) bool {
			if !final {
				return sample.Protected(step) == nil
			}
			checks++
			if fault == "final-guard" {
				lost = true
			}
			return closed(operator) && closed(b.arrived) && !closed(b.measured)
		})
	}
	submit := func(step context.Context, got machines.UpgradeHeartbeatEvidence) error {
		submits++
		if !closed(b.start.measured) || got.Forward == nil || *got.Forward != r {
			return ErrRecoveryRequired
		}
		select {
		case <-operator:
			return nil
		case <-step.Done():
			return step.Err()
		}
	}
	b.qualification.observer = func(step context.Context, got machines.UpgradeHeartbeatEvidence, release func(context.Context) error) error {
		if got.Forward == nil || *got.Forward != r || !closed(operator) || !closed(b.arrived) || closed(b.measured) || checks != 1 {
			return ErrRecoveryRequired
		}
		go func() {
			select {
			case <-step.Done():
				return
			case <-b.measured:
				b.qualification.gate.requested.Store(true)
				close(b.qualification.gate.arrived)
			}
		}()
		return release(step)
	}
	done := make(chan error, 1)
	go func() { done <- s.observeHeartbeat(ctx, in, e.Head, submit, observe) }()
	pending := func(want int) {
		t.Helper()
		synctest.Wait()
		if len(done) != 0 || submits != want || checks != 0 || closed(b.measured) || closed(b.start.measured) != (want == 1) {
			t.Fatal("wrong barrier order", submits, checks)
		}
	}
	pending(0)
	if first == "start" && fault == "cancel" {
		cancel()
	} else {
		b.start.requested.Store(true)
		close(b.start.arrived)
	}
	if first != "start" {
		pending(1)
		verified := func() {
			b.used.Store(true)
			close(b.arrived)
		}
		one, two := func() { close(operator) }, verified
		if first == "verified" {
			one, two = two, one
		}
		one()
		pending(1)
		if fault == "cancel" {
			cancel()
		} else {
			lost = fault == "guard"
			two()
		}
	}
	synctest.Wait()
	select {
	case err := <-done:
		ok := fault == "none"
		if (err == nil) != ok || s.failed.Load() == ok || closed(b.measured) != ok || closed(b.qualification.gate.measured) != ok ||
			submits > 1 || (submits == 1) != (first != "start") || closed(b.start.measured) != (submits == 1) ||
			(checks == 1) != (ok || fault == "final-guard") || checks > 1 {
			t.Fatal("wrong final handoff", err, submits, checks)
		}
	default:
		t.Fatal("observer still blocked")
	}
}
