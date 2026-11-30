//go:build linux

package hostruntime

// SEC-15 part 5: replay across a helper restart of the grants that parts 1
// to 4 argued from code only (report section 8): checkpoint suspend, resume
// and discovery, and the recovery, refusal and transition-ownership probes.
//
// The restart model is the one of parts 1 to 4: the old manager or fleet is
// closed and its flocks released, and the replay goes to a new one that
// shares only the profile, the owner workspaces and the fleet directory
// (restartedHelper, restartedCheckpointFleet). Each replay compares every
// path under the affected roots (type, mode, size and SHA-256) before and
// after and records the hostruntime journal operations.
//
// The route-side generation and expiry checks of discovery, suspend and
// resume are in internal/localhelper grant_replay_part5_routes_test.go.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// sec15p5Manager returns the only manager of a restarted retained-source
// fleet and releases its flock at the end of the test.
func sec15p5Manager(t *testing.T, f *PersistentFleet) *PersistentManager {
	t.Helper()
	if len(f.managers) != 1 {
		t.Fatal("fleet managers", len(f.managers))
	}
	for _, m := range f.managers {
		t.Cleanup(func() { m.mu.Lock(); m.releaseLock(); m.mu.Unlock() })
		return m
	}
	return nil
}

// sec15p5Discovery is the discovery that preceded the fixture's suspend.
func sec15p5Discovery(x *retainedSourceChain) CheckpointDiscovery {
	now := time.Now().UTC()
	s := x.suspend.Source
	s.SuspendCommandSHA256 = ""
	return CheckpointDiscovery{Version: 1, CheckpointID: x.suspend.CheckpointID, ChallengeID: strings.Repeat("8", 32), Source: s, Resources: x.suspend.Resources, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
}

// sec15p5CaptureBackend is a running source session that could capture
// again: the worst case after a restart, where the guest is reachable and
// only the journal stops a second Pause and snapshot.
func sec15p5CaptureBackend(t *testing.T, x *retainedSourceChain) *exitedSourceBackend {
	t.Helper()
	dir := filepath.Join(x.root, "capture-replay")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return &exitedSourceBackend{t: t, dir: dir, identity: x.b.identity}
}

// Suspend is one-shot by its intent and receipt in the owner workspace and
// the source-exit record in the artifact store. Resume is one-shot by the
// durable claim in the ownership store, taken before the intent and before
// any VMM starts. Discovery only reads a running source session. Across a
// restart (twice, so the resume is claimed by the first restarted helper):
// an identical suspend returns the recorded receipt without a capture, with
// or without the retained source session; an identical resume is refused
// before its claim without the source session, and with recovery required
// at manager_claim when the source session is retained; discovery is
// refused because no source runs. Nothing changes under the workspace, and no
// journal record is written.
func TestSEC15SuspendResumeAndDiscoveryReplayAcrossHelperRestart(t *testing.T) {
	ctx := context.Background()
	x := retainedSourceRunning(t)
	roots := []string{filepath.Join(x.root, "workspace")}
	suspended, err := x.m.suspend(ctx, x.suspend, x.observe)
	if err != nil || !suspended.ValidFor(x.suspend) {
		t.Fatal("suspend", err)
	}
	discovery := sec15p5Discovery(x)
	if !discovery.Valid() {
		t.Fatal("invalid discovery fixture")
	}
	refusedDiscovery := func(what string, f *PersistentFleet) {
		t.Helper()
		sec15RefusedUnchanged(t, what, roots, func() error {
			_, e := f.DiscoverCheckpoint(ctx, discovery)
			if e != nil && !errors.Is(e, ErrProfileConflict) {
				t.Errorf("%s: %v, want ErrProfileConflict", what, e)
			}
			return e
		})
	}
	refusedDiscovery("discovery of the suspended source", x.f)

	// First restart: the helper that suspended is gone.
	n1 := restartedCheckpointFleet(t, x.f)
	m1 := sec15p5Manager(t, n1)
	sec15ReplayUnchanged(t, "suspend after restart", roots, snapshotHash(suspended), func() (string, error) {
		r, e := m1.suspend(ctx, x.suspend, x.observe)
		return snapshotHash(r), e
	})
	sec15ReplayUnchanged(t, "fleet suspend after restart", roots, snapshotHash(suspended), func() (string, error) {
		r, e := n1.Suspend(ctx, x.suspend)
		return snapshotHash(r), e
	})
	refusedDiscovery("discovery after restart", n1)
	b1 := retainSuspendedSource(t, m1, suspended.Manifest)
	sec15ReplayUnchanged(t, "suspend with the retained source after restart", roots, snapshotHash(suspended), func() (string, error) {
		r, e := m1.suspend(ctx, x.suspend, x.observe)
		return snapshotHash(r), e
	})
	if b1.captures != 0 || b1.exits != 0 || x.b.captures != 1 || x.b.exits != 1 {
		t.Fatalf("suspend replay reached a backend: captures %d+%d, exits %d+%d", x.b.captures, b1.captures, x.b.exits, b1.exits)
	}

	// The restarted helper takes the resume: claimed, then refused at
	// backend_start by the fixture's space fault, as on lab02.
	x.f, x.m = n1, m1
	x.resume.Manifest = suspended.Manifest
	x.resume.ManifestSHA256 = suspended.Manifest.SHA256()
	x.resume.IssuedAt = time.Now().UTC()
	if !x.resume.Valid() {
		t.Fatal("invalid resume")
	}
	x.faultedResume(t)

	// Second restart: the claimed resume is never started again.
	n2 := restartedCheckpointFleet(t, n1)
	m2 := sec15p5Manager(t, n2)
	sec15RefusedUnchanged(t, "resume after restart", roots, func() error {
		// Without the source session the manager refuses before its
		// claim (recovery required or busy, by projection); never at a
		// backend stage.
		_, e := m2.resume(ctx, x.resume, x.observe)
		var failure *CheckpointResumeFailure
		if !errors.As(e, &failure) || !strings.HasPrefix(failure.Stage, "manager_") || failure.Stage == "manager_intent" {
			t.Errorf("resume after restart: %v, want a refusal before the claim", e)
		}
		return e
	})
	b2 := retainSuspendedSource(t, m2, suspended.Manifest)
	for i := 0; i < 2; i++ {
		trace, stop := durableTrace(t, nil)
		sec15RefusedUnchanged(t, "resume with the retained source after restart", roots, func() error {
			_, e := m2.resume(ctx, x.resume, x.observe)
			var failure *CheckpointResumeFailure
			if !errors.As(e, &failure) || failure.Stage != "manager_claim" || !errors.Is(e, ErrRecoveryRequired) {
				t.Errorf("resume with the retained source after restart: %v, want recovery required at manager_claim", e)
			}
			return e
		})
		stop()
		noJournalWrites(t, *trace, "resume replay")
	}
	sec15ReplayUnchanged(t, "suspend after the claimed resume and a restart", roots, snapshotHash(suspended), func() (string, error) {
		r, e := m2.suspend(ctx, x.suspend, x.observe)
		return snapshotHash(r), e
	})
	refusedDiscovery("discovery after the claimed resume and a restart", n2)
	if b2.captures != 0 || b2.exits != 0 || b2.stops != 0 {
		t.Fatalf("replays reached the retained source: captures %d, exits %d, stops %d", b2.captures, b2.exits, b2.stops)
	}
}

// A crash before the suspend receipt leaves the intent (and, after the
// capture, the published checkpoint and the source-exit record). An
// identical suspend replayed to a restarted helper that holds a running,
// capture-capable session for the same start is refused before the backend:
// no second Pause, snapshot or exit, and nothing changes.
func TestSEC15SuspendReplayAfterCrashNeverCapturesAgain(t *testing.T) {
	ctx := context.Background()
	for _, crash := range []string{"after-intent", "before-receipt"} {
		t.Run(crash, func(t *testing.T) {
			x := retainedSourceRunning(t)
			dir := filepath.Join(x.owner, "persistent-checkpoints")
			switch crash {
			case "after-intent":
				d, e := checkpointDirectory(x.owner, "persistent-checkpoints")
				if e != nil {
					t.Fatal(e)
				}
				if e = writeExclusive(d, x.suspend.Source.SuspendOperationID+".suspend-intent.json", x.suspend); e != nil {
					t.Fatal(e)
				}
			case "before-receipt":
				if _, e := x.m.suspend(ctx, x.suspend, x.observe); e != nil {
					t.Fatal("suspend", e)
				}
				if e := os.Remove(filepath.Join(dir, x.suspend.Source.SuspendOperationID+".suspended.json")); e != nil {
					t.Fatal(e)
				}
			}
			running := x.m.active
			running.State = "running"
			b := sec15p5CaptureBackend(t, x)
			n := restartedHelper(t, x.m, true, b)
			n.active = running
			roots := []string{filepath.Join(x.root, "workspace")}
			for i := 0; i < 2; i++ {
				trace, stop := durableTrace(t, nil)
				sec15RefusedUnchanged(t, "suspend replay after the crash", roots, func() error {
					_, e := n.suspend(ctx, x.suspend, x.observe)
					return e
				})
				stop()
				noJournalWrites(t, *trace, "suspend replay after the crash")
			}
			if b.captures != 0 || b.exits != 0 {
				t.Fatalf("suspend replay after the crash reached the backend: captures %d, exits %d", b.captures, b.exits)
			}
		})
	}
}

// The recovery, refusal and transition-ownership probes only read: their
// grants bind a challenge and a short window, and nothing they do is
// consumed. Replayed to a restarted helper inside the window, each returns
// the same answer (all fields but the observation time) and writes nothing,
// so a replay can neither consume nor fence anything.
func TestSEC15CheckpointProbesReadOnlyAcrossHelperRestart(t *testing.T) {
	ctx := context.Background()
	t.Run("recovery-probe", func(t *testing.T) {
		m, c, g := deadResumeFixture(t)
		now := time.Now().UTC()
		q := CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: g.resumed[c.StartOperationID], IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
		if !q.Valid() {
			t.Fatal("probe fixture invalid")
		}
		validate := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
		answer := func(r CheckpointRecoveryProbeResult, e error) (string, error) {
			if e == nil && !r.ValidFor(q) {
				e = errors.New("invalid probe result")
			}
			r.ObservedAt = time.Time{}
			return snapshotHash(r), e
		}
		want, e := answer(m.probeCheckpointRecovery(ctx, q, validate))
		if e != nil {
			t.Fatal("recovery probe", e)
		}
		n := restartedHelper(t, m, false, nil)
		sec15ReplayUnchanged(t, "recovery probe", []string{n.p.Workspace}, want, func() (string, error) {
			return answer(n.probeCheckpointRecovery(ctx, q, validate))
		})
	})
	t.Run("refusal-probe", func(t *testing.T) {
		m, c := prelaunchManagerFixture(t)
		observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
			return c.Refusal.CurrentCompatibility, nil
		}
		answer := func(r CheckpointResumeRefusalResult, e error) (string, error) {
			if e == nil && !r.ValidFor(c.Refusal.Probe) {
				e = errors.New("invalid refusal result")
			}
			r.ObservedAt = time.Time{}
			return snapshotHash(r), e
		}
		want, e := answer(m.probeCheckpointResumeRefusal(ctx, c.Refusal.Probe, observe))
		if e != nil {
			t.Fatal("refusal probe", e)
		}
		n := liveRestart(t, m)
		roots := []string{n.p.Workspace}
		sec15ReplayUnchanged(t, "refusal probe", roots, want, func() (string, error) {
			return answer(n.probeCheckpointResumeRefusal(ctx, c.Refusal.Probe, observe))
		})
		// The probe fenced nothing: no abort record exists after the replays.
		if _, e := os.Stat(filepath.Join(n.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".aborted.json")); !os.IsNotExist(e) {
			t.Fatal("refusal probe replay left an abort record", e)
		}
	})
	t.Run("transition-ownership-observation", func(t *testing.T) {
		f, q, public := transitionObservationDiskFixture(t, "graceful")
		owner := f.managers[q.Resume.Command.Manifest.Source.DiskOwnerOperationID].p.Workspace
		answer := func(r TransitionOwnershipObservationResult, e error) (string, error) {
			if e == nil && !r.ValidForIssuer(q, public) {
				e = errors.New("invalid observation")
			}
			r.ObservedAt = time.Time{}
			return snapshotHash(r), e
		}
		want, e := answer(f.ObserveTransitionOwnership(ctx, q, public))
		if e != nil {
			t.Fatal("observation", e)
		}
		n := restartedCheckpointFleet(t, f)
		sec15ReplayUnchanged(t, "transition ownership observation", []string{owner, n.dir}, want, func() (string, error) {
			return answer(n.ObserveTransitionOwnership(ctx, q, public))
		})
	})
}
