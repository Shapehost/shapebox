//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01InterruptDispatch(t *testing.T) {
	ctx := t.Context()
	trial := &ins01SwappedTrial{approved: func(string) bool { return false }}
	in := INS01LaunchInput{Pair: ins01LaunchPair, interruption: trial}
	if out, why := INS01Launch(ctx, in); why != "launch-request" || out != (upgradegrant.Terminal{}) {
		t.Fatal("ordinary path admitted interruption")
	}
	if out, why := INS01InterruptAtSwap(ctx, in, trial.approved); why != "interrupt-request" || out != (INS01Interrupted{}) {
		t.Fatal("nested probe admitted")
	}
	in.interruption = nil
	if out, why := INS01InterruptAtSwap(ctx, in, nil); why != "interrupt-request" || out != (INS01Interrupted{}) {
		t.Fatal("no approval")
	}
	in.Pair = hash(nil)
	if out, why := INS01InterruptAtSwap(ctx, in, trial.approved); why != "interrupt-request" || out != (INS01Interrupted{}) {
		t.Fatal("different release pair")
	}
	s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{draft: &ins01LaunchDraft{}}}
	for _, n := range []int{0, 6, 7, 8, 13} {
		o := &stageObserver{}
		for range n {
			o.times = append(o.times, o.last)
		}
		step := context.WithValue(ctx, stageGuardKey{}, o)
		if got := trial.guarded(step, s, true); (got == nil) != (n < 7) || trial.observation != (INS01Interrupted{}) {
			t.Fatal("unreviewed boundary", n)
		}
		o.complete = true
		if trial.guarded(step, s, true) == nil {
			t.Fatal("rollback accepted")
		}
		o.complete = false
		expired, cancel := context.WithCancel(step)
		cancel()
		if trial.guarded(expired, s, true) == nil {
			t.Fatal("expired observation")
		}
	}
	if trial.guarded(ctx, s, true) == nil || trial.guarded(nil, s, true) == nil {
		t.Fatal("missing stage context")
	}
	trial.observation = INS01Interrupted{Stage: "swapped", Count: 7, Plan: hash([]byte("plan")), Generation: hash([]byte("generation")), Authorization: hash([]byte("grant")), LastStage: hash([]byte("swapped"))}
	if !trial.observation.valid() || trial.guarded(context.WithValue(ctx, stageGuardKey{}, &stageObserver{}), s, true) == nil {
		t.Fatal("repeated observation")
	}
	trial.observation.Stage = "rollback_intent"
	if trial.observation.valid() {
		t.Fatal("rollback is not a stopped forward observation")
	}
}
