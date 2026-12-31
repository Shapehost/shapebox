//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestINS01NodeBarrierStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	safe := func(context.Context) error { return nil }
	turn := newINS01StartTurn()
	if turn.finish(ctx) {
		t.Fatal("unrequested measurement")
	}
	turn.requested.Store(true)
	close(turn.arrived)
	if turn.finish(ctx) || !turn.wait(ctx, safe) || turn.wait(ctx, safe) {
		t.Fatal("out of order or duplicate observation")
	}
	select {
	case <-turn.measured:
		t.Fatal("early release")
	default:
	}
	if !turn.finish(ctx) || turn.finish(ctx) || turn.wait(ctx, safe) {
		t.Fatal("measurement replay")
	}
	select {
	case <-turn.measured:
	default:
		t.Fatal("missing handoff")
	}
	for _, name := range []string{"lost", "canceled", "unsolicited", "rejected"} {
		t.Run(name, func(t *testing.T) {
			step, stop := context.WithCancel(ctx)
			defer stop()
			b := newINS01StartTurn()
			b.requested.Store(name != "unsolicited")
			close(b.arrived)
			guard := safe
			switch name {
			case "lost":
				guard = func(context.Context) error { return ErrRecoveryRequired }
			case "canceled":
				stop()
			case "rejected":
				if !b.wait(step, safe) {
					t.Fatal("request lost")
				}
				b.reject("observer-prefix")
				b.reject("observer-live")
				s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{}, barrier: &ins01SupervisorBarrier{start: b}}
				s.timeline.record.Store(&reservedUpgradeIntent{})
				if s.refusal() != "launch-observer-prefix" {
					t.Fatal("first refusal lost")
				}
				s.timeline.failed.Store(true)
				if s.refusal() != "launch-stage-guard" {
					t.Fatal("guard loss masked")
				}
			}
			if b.wait(step, guard) || b.finish(step) {
				t.Fatal("failed observation released installer")
			}
		})
	}
}

func TestINS01NodeBarrierStartRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	root := t.TempDir()
	data, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	h := &ins01StageHolders{reviewed: strings.Repeat("a", 64), state: restoredObserverState{data: data}, live: func(context.Context) error { return nil }}
	stage := &stageObserver{}
	stage.retired.Store(true)
	h.stage.Store(stage)
	attempt := filepath.Join(root, "service-upgrade", "0001-"+h.reviewed)
	if err := os.MkdirAll(attempt, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := h.verifiedEntry(ctx, "plan.json"); err == nil {
		t.Fatal("unexpected file allowed")
	}
	b := &ins01InstallerBarrier{guard: h, exchange: &ins01Exchange{}}
	// A retired forward stage cannot be reused as rollback evidence.
	// A forward launch waits until node_started has actually appeared.
	if err := b.exclusive(ctx); (err != nil) != INS01RollbackPair || b.lost.Load() != INS01RollbackPair || b.starting.Load() || b.sampled.Load() || b.passed.Load() {
		t.Fatal("early barrier")
	}
	start := filepath.Join(attempt, nodeStartedName)
	verify := filepath.Join(attempt, nodeVerifiedName)
	if err := os.WriteFile(verify, []byte("early"), 0600); err != nil {
		t.Fatal(err)
	}
	if b.exclusive(ctx) == nil || !b.lost.Load() || b.sampled.Load() || b.passed.Load() {
		t.Fatal("early verified record")
	}
	if err := os.Rename(verify, start); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		if present, err := h.verifiedEntry(ctx, nodeStartedName); err != nil || !present {
			t.Fatal("missing node start")
		}
	}
	if err := os.Link(start, start+".second"); err != nil {
		t.Fatal(err)
	}
	if present, err := h.verifiedEntry(ctx, nodeStartedName); err == nil || present {
		t.Fatal("linked start")
	}
	if err := os.Remove(start); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(start+".second", start); err != nil {
		t.Fatal(err)
	}
	if present, err := h.verifiedEntry(ctx, nodeStartedName); err == nil || present {
		t.Fatal("redirected start")
	}
	s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{draft: &ins01LaunchDraft{reviewed: h.reviewed}}, barrier: &ins01SupervisorBarrier{start: newINS01StartTurn()}}
	q := ins01LaunchChallenge{Role: ins01ConfirmStart, Reviewed: h.reviewed, Node: "extra"}
	if _, err := s.answer(ctx, q); err == nil || s.barrier.start.requested.Load() {
		t.Fatal("malformed challenge")
	}
}

func TestINS01ObservationWatchProcesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	r, e := completionFixture(t)
	var p upgradeJournalPlan
	if !canonicalUpgradeRecord(r.journal.records[r.attempt]["plan.json"], &p) {
		t.Fatal("plan")
	}
	turn := newINS01StartTurn()
	o := ins01ForwardObserver{closed: 10, started: 20, generation: e.generation, proof: e.proof, plan: p,
		in: INS01ObservationInput{TargetSHA256: p.Binding.TargetAgentSHA256, turn: turn}}
	o.releases.target[1] = e.target
	o.units.helper.started, o.units.helper.changed, o.units.helper.invocation = 12, 14, strings.Repeat("a", 32)
	o.units.node.started, o.units.node.changed, o.units.node.invocation = 16, 18, strings.Repeat("b", 32)
	calls, drift := 0, 0
	read := func(_ context.Context, plan Plan, digest string) (runningUpgradeUnits, error) {
		calls++
		if digest != p.Binding.TargetAgentSHA256 || plan.Agent.SHA256 != digest {
			t.Fatal("wrong plan")
		}
		u := o.units
		if drift == calls {
			u.nodeProcess.pid++
		}
		return u, nil
	}
	if o.watchProcesses(ctx, read) || calls != 0 {
		t.Fatal("missing turn")
	}
	turn.requested.Store(true)
	close(turn.arrived)
	if !turn.wait(ctx, func(context.Context) error { return nil }) || !turn.finish(ctx) {
		t.Fatal("turn")
	}
	if !o.watchProcesses(ctx, read) || calls != 2 {
		t.Fatal("missing process pair", calls)
	}
	for drift = 1; drift <= 2; drift++ {
		calls = 0
		if o.watchProcesses(ctx, read) || calls != drift {
			t.Fatal("replaced process", drift)
		}
	}
	o.in.TargetSHA256 = hash(nil)
	if o.watchProcesses(ctx, read) {
		t.Fatal("changed digest")
	}
}
