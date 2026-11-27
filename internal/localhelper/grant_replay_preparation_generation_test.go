package localhelper

// SEC-15 part 3: the checkpoint preparation routes. Their grants bind the
// node generation of the machine being recovered, which is a historical
// generation after a reboot. By design a current helper accepts it, because
// recovery has to work across a reboot. A helper started for historical
// recovery of one generation refuses a grant for any other generation before
// the manager. An expired grant or request is refused before the manager.
// A preparation is not one-shot at the route: a replay inside the window
// reaches the manager again, which only opens a new in-memory session with a
// random id that the old execution grant cannot bind
// (internal/hostruntime grant_replay_restart_part3_linux_test.go).

import (
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type sec15PrepRoute struct {
	path, node, generation, operation, scope, hash string
	body                                           func(executiongrant.Grant) any
	fake                                           persistentRuntime
	calls                                          func() int
}

func sec15PrepRoutes(issued, expires time.Time) map[string]sec15PrepRoute {
	out := map[string]sec15PrepRoute{}
	{
		c := ordinaryHelperCommand()
		q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryHelperFake{}
		out["ordinary-recovery"] = sec15PrepRoute{"ordinary-resume-recovery-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeRecoveryPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeRecoveryPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := ordinaryRepairHelperCommand()
		q := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: issued, ExpiresAt: expires}}
		f := &ordinaryRepairHelperFake{}
		out["ordinary-recovery-repair"] = sec15PrepRoute{"ordinary-resume-recovery-repair-prepare", c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeRecoveryRepairPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := ordinaryDisposalHelperCommand()
		q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryDisposalHelperFake{}
		out["ordinary-disposal"] = sec15PrepRoute{"ordinary-resume-disposal-prepare", c.Recovery.Command.Resume.Manifest.Source.NodeID, c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := ordinaryCleanupHelperCommand()
		q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryCleanupHelperFake{}
		out["ordinary-cleanup"] = sec15PrepRoute{"ordinary-resume-cleanup-prepare", c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeCleanupPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := transitionAmbiguousHelperCommand()
		q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionAmbiguousHelperFake{}
		out["transition-ambiguous"] = sec15PrepRoute{"transition-ambiguous-prepare", c.Execution.Request.Command.Manifest.Source.NodeID, c.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionAmbiguousPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionAmbiguousPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := transitionAmbiguousDisposalHelperCommand()
		q := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionAmbiguousDisposalHelperFake{}
		out["transition-ambiguous-disposal"] = sec15PrepRoute{"transition-ambiguous-disposal-prepare", c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionAmbiguousDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := transitionDisposalHelperCommand()
		q := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionDisposalHelperFake{}
		out["transition-disposal"] = sec15PrepRoute{"transition-disposal-prepare", c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := transitionPredecessorDisposalHelperCommand()
		q := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionPredecessorDisposalHelperFake{}
		out["transition-predecessor-disposal"] = sec15PrepRoute{"transition-predecessor-disposal-prepare", c.Transition.Manifest.Source.NodeID, c.Transition.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionPredecessorDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := transitionTerminalHelperCommand()
		q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionTerminalHelperFake{}
		out["transition-terminal"] = sec15PrepRoute{"transition-terminal-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionTerminalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionTerminalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := disposalHelperCommand()
		q := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &disposalHelperFake{}
		out["resume-disposal"] = sec15PrepRoute{"resume-disposal-prepare", c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointResumeDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointResumeDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	{
		c := retirementHelperCommand()
		q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &retirementHelperFake{}
		out["resume-retirement"] = sec15PrepRoute{"resume-retirement-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointResumeRetirementPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointResumeRetirementPrepareRequest{q, g} }, f, func() int { return f.calls }}
	}
	return out
}

func TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry(t *testing.T) {
	s := sec15Signer(t)
	// The fixture commands are stamped when they are built and a request may
	// not predate its command, so the window starts just after them.
	now := time.Now().UTC().Add(300 * time.Millisecond)
	window := 1500 * time.Millisecond
	routes := sec15PrepRoutes(now, now.Add(window))
	if len(routes) != 11 {
		t.Fatal("preparation scopes", len(routes))
	}
	time.Sleep(time.Until(now) + 10*time.Millisecond)
	type replay struct {
		r    sec15PrepRoute
		body any
	}
	replays := map[string]replay{}
	for name, r := range routes {
		g, e := s.SignCheckpoint(r.scope, r.hash, r.node, r.generation, r.operation, now, now.Add(window))
		if e != nil {
			t.Fatal(name, e)
		}
		body := r.body(g)
		current := &runtimeHandler{manager: r.fake, trust: RuntimeTrust{NodeID: r.node, PublicKey: s.PublicKey()}}
		// The consumed grant: accepted once, then the identical replay
		// reaches the manager again (a preparation is not one-shot here).
		for i := 1; i <= 2; i++ {
			if w := sec15Post(current, checkpointPrefix+r.path, body); w.Code != 200 || r.calls() != i {
				t.Fatalf("%s: preparation %d: %d %s calls=%d", name, i, w.Code, w.Body.String(), r.calls())
			}
		}
		// A helper started for historical recovery of another generation.
		for _, generation := range []string{strings.Repeat("f", 64), rebootedObservation(t).SHA256} {
			historical := &runtimeHandler{manager: r.fake, trust: RuntimeTrust{NodeID: r.node, PublicKey: s.PublicKey()}, historicalGeneration: generation}
			if w := sec15Post(historical, checkpointPrefix+r.path, body); w.Code == 200 || r.calls() != 2 {
				t.Fatalf("%s: replay to generation %s: %d calls=%d", name, generation[:8], w.Code, r.calls())
			}
		}
		// The same generation in historical recovery still reaches the manager.
		same := &runtimeHandler{manager: r.fake, trust: RuntimeTrust{NodeID: r.node, PublicKey: s.PublicKey()}, historicalGeneration: r.generation}
		if w := sec15Post(same, checkpointPrefix+r.path, body); w.Code != 200 || r.calls() != 3 {
			t.Fatalf("%s: same historical generation: %d calls=%d", name, w.Code, r.calls())
		}
		replays[name] = replay{r, body}
	}
	time.Sleep(time.Until(now.Add(window)) + 100*time.Millisecond)
	for name, x := range replays {
		h := &runtimeHandler{manager: x.r.fake, trust: RuntimeTrust{NodeID: x.r.node, PublicKey: s.PublicKey()}}
		if w := sec15Post(h, checkpointPrefix+x.r.path, x.body); w.Code == 200 || x.r.calls() != 3 {
			t.Fatalf("%s: expired replay: %d calls=%d", name, w.Code, x.r.calls())
		}
	}
}
