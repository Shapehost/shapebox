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

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type sec15PrepRoute struct {
	path, node, generation, operation, scope, hash string
	body                                           func(executiongrant.Grant) any
	fake                                           persistentRuntime
	calls                                          func() int
	issued, expires                                time.Time
}

// sec15PrepRoutes returns one builder per preparation route. A builder makes
// its fixture command first and stamps the request after it, with a window
// of the given length, issued offset from now (a positive offset makes a
// request that is not valid yet): a request may not predate its command, and
// the command builders stamp the wall clock. One shared window for all eleven
// routes failed under -race, which slows the builders and the posts: the
// last commands built were newer than the request (an invalid request has no
// SHA-256, so the grant could not be signed), and the later routes' posts ran
// after the window had closed.
func sec15PrepRoutes() map[string]func(offset, window time.Duration) sec15PrepRoute {
	out := map[string]func(time.Duration, time.Duration) sec15PrepRoute{}
	stamp := func(offset, window time.Duration) (time.Time, time.Time) {
		issued := time.Now().UTC().Add(offset)
		return issued, issued.Add(window)
	}
	out["ordinary-recovery"] = func(offset, window time.Duration) sec15PrepRoute {
		c := ordinaryHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryHelperFake{}
		return sec15PrepRoute{"ordinary-resume-recovery-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeRecoveryPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeRecoveryPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["ordinary-recovery-repair"] = func(offset, window time.Duration) sec15PrepRoute {
		c := ordinaryRepairHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: issued, ExpiresAt: expires}}
		f := &ordinaryRepairHelperFake{}
		return sec15PrepRoute{"ordinary-resume-recovery-repair-prepare", c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeRecoveryRepairPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["ordinary-disposal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := ordinaryDisposalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryDisposalHelperFake{}
		return sec15PrepRoute{"ordinary-resume-disposal-prepare", c.Recovery.Command.Resume.Manifest.Source.NodeID, c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["ordinary-cleanup"] = func(offset, window time.Duration) sec15PrepRoute {
		c := ordinaryCleanupHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &ordinaryCleanupHelperFake{}
		return sec15PrepRoute{"ordinary-resume-cleanup-prepare", c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return ordinaryResumeCleanupPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["transition-ambiguous"] = func(offset, window time.Duration) sec15PrepRoute {
		c := transitionAmbiguousHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionAmbiguousHelperFake{}
		return sec15PrepRoute{"transition-ambiguous-prepare", c.Execution.Request.Command.Manifest.Source.NodeID, c.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionAmbiguousPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionAmbiguousPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["transition-ambiguous-disposal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := transitionAmbiguousDisposalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionAmbiguousDisposalHelperFake{}
		return sec15PrepRoute{"transition-ambiguous-disposal-prepare", c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID, c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionAmbiguousDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["transition-disposal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := transitionDisposalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionDisposalHelperFake{}
		return sec15PrepRoute{"transition-disposal-prepare", c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["transition-predecessor-disposal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := transitionPredecessorDisposalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionPredecessorDisposalHelperFake{}
		return sec15PrepRoute{"transition-predecessor-disposal-prepare", c.Transition.Manifest.Source.NodeID, c.Transition.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionPredecessorDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["transition-terminal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := transitionTerminalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &transitionTerminalHelperFake{}
		return sec15PrepRoute{"transition-terminal-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointTransitionTerminalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointTransitionTerminalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["resume-disposal"] = func(offset, window time.Duration) sec15PrepRoute {
		c := disposalHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &disposalHelperFake{}
		return sec15PrepRoute{"resume-disposal-prepare", c.Retirement.Command.Resume.Manifest.Source.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointResumeDisposalPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointResumeDisposalPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	out["resume-retirement"] = func(offset, window time.Duration) sec15PrepRoute {
		c := retirementHelperCommand()
		issued, expires := stamp(offset, window)
		q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}
		f := &retirementHelperFake{}
		return sec15PrepRoute{"resume-retirement-prepare", c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, executiongrant.CheckpointResumeRetirementPrepareScope, q.SHA256(), func(g executiongrant.Grant) any { return checkpointResumeRetirementPrepareRequest{q, g} }, f, func() int { return f.calls }, issued, expires}
	}
	return out
}

func TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry(t *testing.T) {
	s := sec15Signer(t)
	routes := sec15PrepRoutes()
	if len(routes) != 11 {
		t.Fatal("preparation scopes", len(routes))
	}
	// Each route's window opens when its request is stamped, just after its
	// command, and covers only that route's five posts; it is long enough for
	// them under -race.
	const window = 3 * time.Second
	type replay struct {
		r    sec15PrepRoute
		body any
	}
	replays := map[string]replay{}
	var closed time.Time
	for name, build := range routes {
		r := build(0, window)
		if r.expires.After(closed) {
			closed = r.expires
		}
		g, e := s.SignCheckpoint(r.scope, r.hash, r.node, r.generation, r.operation, r.issued, r.expires)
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
	// Every window has closed: an identical replay is refused before the
	// manager. The request and its grant close together, so the request's own
	// window refuses it first (400), before the grant is verified (403).
	// TestSEC15PreparationRequestAndGrantWindowsRefusedByTheirOwnCheck splits
	// the two windows apart.
	time.Sleep(time.Until(closed) + 100*time.Millisecond)
	for name, x := range replays {
		h := &runtimeHandler{manager: x.r.fake, trust: RuntimeTrust{NodeID: x.r.node, PublicKey: s.PublicKey()}}
		w := sec15Post(h, checkpointPrefix+x.r.path, x.body)
		if got := strings.TrimSpace(w.Body.String()); w.Code != 400 || got != sec15PrepRequestRefusal[name] || x.r.calls() != 3 {
			t.Fatalf("%s: expired replay: %d %q calls=%d", name, w.Code, got, x.r.calls())
		}
	}
}

// sec15PrepRequestRefusal is each preparation route's refusal of a request
// outside its own window (400). A grant that fails verification, or a request
// that outlives its grant, gets sec15PrepAuthorityRefusal (403) instead.
var sec15PrepRequestRefusal = map[string]string{
	"ordinary-recovery":               "invalid ordinary recovery preparation",
	"ordinary-recovery-repair":        "invalid ordinary recovery preparation",
	"ordinary-disposal":               "invalid ordinary disposal preparation",
	"ordinary-cleanup":                "invalid ordinary cleanup preparation",
	"transition-ambiguous":            "invalid transition recovery preparation",
	"transition-ambiguous-disposal":   "invalid transition recovery preparation",
	"transition-disposal":             "invalid transition recovery preparation",
	"transition-predecessor-disposal": "invalid transition recovery preparation",
	"transition-terminal":             "invalid transition recovery preparation",
	"resume-disposal":                 "invalid disposal preparation",
	"resume-retirement":               "invalid retirement preparation",
}

const sec15PrepAuthorityRefusal = "invalid preparation authority"

// SEC-15: every preparation route checks the request's own window (400), the
// grant (403: signature, scope, hash, node, generation, not-before and
// expiry) and that the request does not outlive its grant (403). Each case
// fails exactly one of them and passes the others, so removing that check
// lets the post reach the manager. Each case builds its own request and
// grant, so no case depends on another's timing.
//
// A grant that has expired while its request is still valid cannot reach the
// grant's expiry check alone: such a request outlives its grant, so the
// outlive check refuses it too, with the same 403. That case only proves the
// refusal comes from the authority stage, not the request's window; the
// outlive check alone is proved by a request that outlives a grant that is
// still valid.
func TestSEC15PreparationRequestAndGrantWindowsRefusedByTheirOwnCheck(t *testing.T) {
	s := sec15Signer(t)
	routes := sec15PrepRoutes()
	if len(routes) != len(sec15PrepRequestRefusal) {
		t.Fatal("preparation scopes", len(routes), len(sec15PrepRequestRefusal))
	}
	other := rebootedObservation(t).SHA256
	type prepared struct {
		r    sec15PrepRoute
		body any
	}
	sign := func(name string, r sec15PrepRoute, generation string, issued, expires time.Time) prepared {
		t.Helper()
		g, e := s.SignCheckpoint(r.scope, r.hash, r.node, generation, r.operation, issued, expires)
		if e != nil {
			t.Fatal(name, e)
		}
		return prepared{r, r.body(g)}
	}
	refused := func(name, label string, p prepared, code int, want string) {
		t.Helper()
		h := &runtimeHandler{manager: p.r.fake, trust: RuntimeTrust{NodeID: p.r.node, PublicKey: s.PublicKey()}}
		w := sec15Post(h, checkpointPrefix+p.r.path, p.body)
		if got := strings.TrimSpace(w.Body.String()); w.Code != code || got != want || p.r.calls() != 0 {
			t.Fatalf("%s: %s: %d %q calls=%d, want %d %q before the manager", name, label, w.Code, got, p.r.calls(), code, want)
		}
	}
	// Cases that need a window to close: build every route's first, then
	// sleep once past the latest close.
	type closing struct{ requestExpired, grantExpired prepared }
	closings := map[string]closing{}
	var closed time.Time
	for name, build := range routes {
		// The request's own window closes after 50ms; its grant stays valid
		// for two minutes.
		q := build(0, 50*time.Millisecond)
		// The request stays valid for two minutes; its grant expires after
		// 50ms.
		g := build(0, 2*time.Minute)
		grantExpires := g.issued.Add(50 * time.Millisecond)
		for _, at := range []time.Time{q.expires, grantExpires} {
			if at.After(closed) {
				closed = at
			}
		}
		closings[name] = closing{sign(name, q, q.generation, q.issued, q.issued.Add(2*time.Minute)), sign(name, g, g.generation, g.issued, grantExpires)}
	}
	// Cases with nothing to wait for; every window here is minutes long.
	for name, build := range routes {
		request := sec15PrepRequestRefusal[name]
		// The request is not valid for another minute; its grant is.
		r := build(time.Minute, time.Minute)
		refused(name, "request not yet valid, grant valid", sign(name, r, r.generation, time.Now().UTC(), r.expires), 400, request)
		// Both valid now, but the request outlives its grant by a minute.
		r = build(0, 2*time.Minute)
		refused(name, "request outlives a valid grant", sign(name, r, r.generation, r.issued, r.expires.Add(-time.Minute)), 403, sec15PrepAuthorityRefusal)
		// The request is valid; its grant is not valid for another minute,
		// beyond the verifier's five-second clock allowance.
		r = build(0, 2*time.Minute)
		refused(name, "grant not yet valid, request valid", sign(name, r, r.generation, r.issued.Add(time.Minute), r.expires), 403, sec15PrepAuthorityRefusal)
		// The request is valid; its grant binds another node generation.
		r = build(0, 2*time.Minute)
		if other == r.generation {
			t.Fatal(name, "rebooted generation fixture equals the route's")
		}
		refused(name, "grant for another generation, request valid", sign(name, r, other, r.issued, r.expires), 403, sec15PrepAuthorityRefusal)
	}
	time.Sleep(time.Until(closed) + 100*time.Millisecond)
	for name, c := range closings {
		refused(name, "request expired, grant valid", c.requestExpired, 400, sec15PrepRequestRefusal[name])
		refused(name, "grant expired, request valid", c.grantExpired, 403, sec15PrepAuthorityRefusal)
	}
}
