package localhelper

// SEC-15 part 5 at the helper routes: checkpoint discovery, suspend and
// resume. Their grants bind the node generation, and checkpointAuthority
// compares it with the helper's own current observation. A grant replayed to
// a helper that restarted on another generation (a host reboot) or after its
// expiry is refused before the manager. A replay to a restarted helper on the
// same generation reaches the manager, whose journal decides: the recorded
// suspend receipt, or a refused resume claim
// (internal/hostruntime grant_replay_restart_part5_linux_test.go).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type sec15Part5Fake struct {
	runtimeFake
	runtimeCheckpointer
	calls int
}

func (f *sec15Part5Fake) DiscoverCheckpoint(context.Context, hostruntime.CheckpointDiscovery) (hostruntime.CheckpointDiscoveryResult, error) {
	f.calls++
	return hostruntime.CheckpointDiscoveryResult{}, hostruntime.ErrProfileConflict
}
func (f *sec15Part5Fake) Suspend(context.Context, hostruntime.SuspendCommand) (hostruntime.SuspendResult, error) {
	f.calls++
	return hostruntime.SuspendResult{}, hostruntime.ErrRecoveryRequired
}
func (f *sec15Part5Fake) Resume(context.Context, hostruntime.ResumeCommand) (hostruntime.ResumeResult, error) {
	f.calls++
	return hostruntime.ResumeResult{}, hostruntime.ErrRecoveryRequired
}

func TestSEC15CheckpointSourceGrantReplayToAnotherGenerationAndAfterExpiry(t *testing.T) {
	s := sec15Signer(t)
	observed, rebooted := runtimeObservation(), rebootedObservation(t)
	now := time.Now().UTC()
	window := 1500 * time.Millisecond

	suspend, _, _ := helperRecoveryCommands()
	a := observed.Generation.Artifacts
	suspend.Source.NodeGenerationSHA256 = observed.SHA256
	suspend.Source.KernelSHA256, suspend.Source.RootFSSHA256, suspend.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	suspend.Source.FirecrackerSHA256, suspend.Source.JailerSHA256, suspend.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	suspend.Resources = observed.Generation.EffectiveRuntimeProfile()
	suspend.Source.RuntimeProfileSHA256 = suspend.Resources.SHA256()
	if !suspend.Valid() {
		t.Fatal("invalid suspend fixture")
	}
	discovery := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: suspend.CheckpointID, ChallengeID: strings.Repeat("8", 32), Source: suspend.Source, Resources: suspend.Resources, IssuedAt: now, ExpiresAt: now.Add(window)}
	if !discovery.Valid() {
		t.Fatal("invalid discovery fixture")
	}
	resume, _ := diagnosticResumeFixture(t)
	r := *resume.CheckpointResume

	type route struct {
		path, node string
		body       func(executiongrant.Grant) any
		sign       func() (executiongrant.Grant, error)
	}
	routes := map[string]route{
		"discover": {"discover", suspend.Source.NodeID, func(g executiongrant.Grant) any {
			return RuntimeCheckpointDiscoveryRequest{Command: discovery, Grant: g}
		}, func() (executiongrant.Grant, error) {
			return s.SignCheckpoint(executiongrant.CheckpointDiscoveryScope, discovery.SHA256(), suspend.Source.NodeID, observed.SHA256, suspend.Source.SuspendOperationID, now, now.Add(window))
		}},
		"suspend": {"suspend", suspend.Source.NodeID, func(g executiongrant.Grant) any { return RuntimeCheckpointSuspendRequest{Command: suspend, Grant: g} }, func() (executiongrant.Grant, error) {
			return s.SignCheckpoint(executiongrant.CheckpointSuspendScope, suspend.SHA256(), suspend.Source.NodeID, observed.SHA256, suspend.Source.SuspendOperationID, now, now.Add(window))
		}},
		"resume": {"resume", resume.NodeID, func(g executiongrant.Grant) any { return RuntimeCheckpointResumeRequest{Command: resume, Grant: g} }, func() (executiongrant.Grant, error) {
			return s.SignCheckpoint(executiongrant.CheckpointResumeScope, r.SHA256(), resume.NodeID, observed.SHA256, resume.OperationID, now, now.Add(window))
		}},
	}
	helper := func(f *sec15Part5Fake, node string, g hostruntime.GenerationObservation) *runtimeHandler {
		return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
	}
	type replay struct {
		r    route
		f    *sec15Part5Fake
		body any
	}
	replays := map[string]replay{}
	for name, x := range routes {
		g, e := x.sign()
		if e != nil {
			t.Fatal(name, e)
		}
		body := x.body(g)
		f := &sec15Part5Fake{}
		// The consumed grant reaches the manager (the fake's refusal stands
		// for whatever its journal answers).
		if w := sec15Post(helper(f, x.node, observed), checkpointPrefix+x.path, body); w.Code == 403 || w.Code == 400 || f.calls != 1 {
			t.Fatalf("%s: consume: %d %s calls=%d", name, w.Code, w.Body.String(), f.calls)
		}
		// A helper restarted on another generation refuses before the manager.
		if w := sec15Post(helper(f, x.node, rebooted), checkpointPrefix+x.path, body); w.Code != 403 || f.calls != 1 {
			t.Fatalf("%s: replay to another generation: %d %s calls=%d", name, w.Code, w.Body.String(), f.calls)
		}
		// The same generation after a restart: the manager decides again.
		if w := sec15Post(helper(f, x.node, observed), checkpointPrefix+x.path, body); w.Code == 403 || w.Code == 400 || f.calls != 2 {
			t.Fatalf("%s: same-generation replay not delegated: %d calls=%d", name, w.Code, f.calls)
		}
		replays[name] = replay{x, f, body}
	}
	time.Sleep(time.Until(now.Add(window)) + 100*time.Millisecond)
	for name, x := range replays {
		if w := sec15Post(helper(x.f, x.r.node, observed), checkpointPrefix+x.r.path, x.body); w.Code != 403 || x.f.calls != 2 {
			t.Fatalf("%s: expired replay: %d %s calls=%d", name, w.Code, w.Body.String(), x.f.calls)
		}
	}
}

// CKP-105 follow-up S2: the suspend recovery probe and the suspend bind the
// same suspend operation, node and node generation. Neither grant authorizes
// the other route, whichever digest it is signed over.
func TestSEC15SuspendRecoveryProbeAndSuspendGrantsAreDisjoint(t *testing.T) {
	s := sec15Signer(t)
	observed := runtimeObservation()
	now := time.Now().UTC()
	suspend, _, _ := helperRecoveryCommands()
	a := observed.Generation.Artifacts
	suspend.Source.NodeGenerationSHA256 = observed.SHA256
	suspend.Source.KernelSHA256, suspend.Source.RootFSSHA256, suspend.Source.DataDiskSHA256 = a.Kernel, a.RootFS, a.DataDisk
	suspend.Source.FirecrackerSHA256, suspend.Source.JailerSHA256, suspend.Source.InitrdSHA256 = a.Firecracker, a.Jailer, a.Initrd
	suspend.Resources = observed.Generation.EffectiveRuntimeProfile()
	suspend.Source.RuntimeProfileSHA256 = suspend.Resources.SHA256()
	probe := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: suspend, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
	if !suspend.Valid() || !probe.Valid() {
		t.Fatal("fixture")
	}
	src := suspend.Source
	sign := func(scope, hash string) executiongrant.Grant {
		g, e := s.SignCheckpoint(scope, hash, src.NodeID, src.NodeGenerationSHA256, src.SuspendOperationID, now, now.Add(20*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	suspender := &sec15Part5Fake{}
	h := &runtimeHandler{manager: suspender, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }}
	for _, hash := range []string{suspend.SHA256(), probe.SHA256()} {
		if w := sec15Post(h, checkpointPrefix+"suspend", RuntimeCheckpointSuspendRequest{Command: suspend, Grant: sign(executiongrant.CheckpointSuspendRecoveryProbeScope, hash)}); w.Code != 403 || suspender.calls != 0 {
			t.Fatalf("probe grant reached suspend: %d calls=%d", w.Code, suspender.calls)
		}
	}
	if w := sec15Post(h, checkpointPrefix+"suspend", RuntimeCheckpointSuspendRequest{Command: suspend, Grant: sign(executiongrant.CheckpointSuspendScope, suspend.SHA256())}); w.Code == 403 || suspender.calls != 1 {
		t.Fatalf("own suspend grant: %d calls=%d", w.Code, suspender.calls)
	}
	observer := &suspendRecoveryObserverFake{}
	p := &runtimeHandler{manager: observer, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}}
	for _, hash := range []string{suspend.SHA256(), probe.SHA256()} {
		if w := sec15Post(p, checkpointPrefix+"suspend-recovery-probe", RuntimeSuspendRecoveryProbeRequest{Probe: probe, Grant: sign(executiongrant.CheckpointSuspendScope, hash)}); w.Code != 403 || observer.calls != 0 {
			t.Fatalf("suspend grant reached the probe: %d calls=%d", w.Code, observer.calls)
		}
	}
	if w := sec15Post(p, checkpointPrefix+"suspend-recovery-probe", RuntimeSuspendRecoveryProbeRequest{Probe: probe, Grant: sign(executiongrant.CheckpointSuspendRecoveryProbeScope, probe.SHA256())}); w.Code != 200 || observer.calls != 1 {
		t.Fatalf("own probe grant: %d %s calls=%d", w.Code, w.Body.String(), observer.calls)
	}
}

// CKP-105 follow-up S3: the suspend abort, the suspend and the suspend
// recovery probe all name the same node and node generation, and the probe
// and the suspend the same operation. No grant of one authorizes another,
// whichever digest and operation it is signed over.
func TestSEC15SuspendAbortGrantDisjointFromSuspendAndProbe(t *testing.T) {
	s := sec15Signer(t)
	observed := runtimeObservation()
	c := helperSuspendAbortCommand()
	suspend, probe := c.Suspend(), c.Observation.Probe
	src := suspend.Source
	now := time.Now().UTC()
	sign := func(scope, hash, operation string) executiongrant.Grant {
		g, e := s.SignCheckpoint(scope, hash, src.NodeID, src.NodeGenerationSHA256, operation, now, now.Add(20*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	type grantCase struct{ scope, hash, operation string }
	foreign := func(own string) []grantCase {
		var out []grantCase
		for _, scope := range []string{executiongrant.CheckpointSuspendScope, executiongrant.CheckpointSuspendRecoveryProbeScope, executiongrant.CheckpointSuspendAbortScope, executiongrant.CheckpointAbortScope} {
			if scope == own {
				continue
			}
			for _, hash := range []string{suspend.SHA256(), probe.SHA256(), c.SHA256()} {
				for _, op := range []string{src.SuspendOperationID, c.OperationID} {
					out = append(out, grantCase{scope, hash, op})
				}
			}
		}
		return out
	}
	generation := func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }
	aborter := &suspendAborterFake{}
	a := &runtimeHandler{manager: aborter, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: generation}
	for _, g := range foreign(executiongrant.CheckpointSuspendAbortScope) {
		if w := sec15Post(a, checkpointPrefix+"suspend-abort", RuntimeSuspendAbortRequest{Command: c, Grant: sign(g.scope, g.hash, g.operation)}); w.Code != 403 || aborter.calls != 0 {
			t.Fatalf("%s grant reached the abort: %d calls=%d", g.scope, w.Code, aborter.calls)
		}
	}
	// The abort's own scope over the suspend operation is not the abort's.
	if w := sec15Post(a, checkpointPrefix+"suspend-abort", RuntimeSuspendAbortRequest{Command: c, Grant: sign(executiongrant.CheckpointSuspendAbortScope, c.SHA256(), src.SuspendOperationID)}); w.Code != 403 || aborter.calls != 0 {
		t.Fatalf("abort grant over the suspend operation: %d", w.Code)
	}
	if w := sec15Post(a, checkpointPrefix+"suspend-abort", RuntimeSuspendAbortRequest{Command: c, Grant: sign(executiongrant.CheckpointSuspendAbortScope, c.SHA256(), c.OperationID)}); w.Code != 200 || aborter.calls != 1 {
		t.Fatalf("own abort grant: %d %s calls=%d", w.Code, w.Body.String(), aborter.calls)
	}
	suspender := &sec15Part5Fake{}
	h := &runtimeHandler{manager: suspender, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: generation}
	for _, g := range foreign(executiongrant.CheckpointSuspendScope) {
		if w := sec15Post(h, checkpointPrefix+"suspend", RuntimeCheckpointSuspendRequest{Command: suspend, Grant: sign(g.scope, g.hash, g.operation)}); w.Code != 403 || suspender.calls != 0 {
			t.Fatalf("%s grant reached suspend: %d calls=%d", g.scope, w.Code, suspender.calls)
		}
	}
	observer := &suspendRecoveryObserverFake{}
	p := &runtimeHandler{manager: observer, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}}
	for _, g := range foreign(executiongrant.CheckpointSuspendRecoveryProbeScope) {
		if w := sec15Post(p, checkpointPrefix+"suspend-recovery-probe", RuntimeSuspendRecoveryProbeRequest{Probe: probe, Grant: sign(g.scope, g.hash, g.operation)}); w.Code != 403 || observer.calls != 0 {
			t.Fatalf("%s grant reached the probe: %d calls=%d", g.scope, w.Code, observer.calls)
		}
	}
}
