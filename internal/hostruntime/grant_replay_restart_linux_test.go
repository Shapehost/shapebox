//go:build linux

package hostruntime

// SEC-15: replay of a consumed signed grant across a helper restart.
//
// A helper restart loses every in-memory field of a PersistentManager
// (session, active runtime, execActive, the profile flock) and keeps only the
// root-owned workspace journals. restartedHelper models exactly that: the old
// manager is closed and its flock released, and the replay goes to a new
// manager that shares nothing with it but the Profile (and so the workspace).
// Each test consumes a grant, restarts, replays the identical grant inside its
// validity window and checks that the action does not run again: the helper
// answers with the durably recorded receipt (or an "unknown" tombstone when
// the crash came before a result), or refuses with a typed error.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// restartedHelper drops the old manager's memory and returns a manager that
// only shares its profile and workspace. With live set, the new helper also
// holds a running session for the same start (the worst case: the guest that
// ran the action is reachable again), so a replay that re-ran the action would
// reach the new backend.
func restartedHelper(t *testing.T, old *PersistentManager, live bool, backend persistentBackend) *PersistentManager {
	t.Helper()
	old.mu.Lock()
	active := old.active
	old.closed = true
	old.session = nil
	old.execActive = nil
	old.releaseLock()
	old.mu.Unlock()
	m := &PersistentManager{ctx: context.Background(), p: old.p}
	if live {
		lock, e := persistentLock(m.p.Workspace)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { lock.Close() })
		m.lock = lock
		m.session = backend
		m.active = active
	}
	return m
}

// durableTrace records completed hostruntime journal operations until the
// returned stop is called. fail, when non-nil, sees every operation before
// (Done false: an error suppresses it) and after it ran (Done true: an error
// replaces its result, an ambiguous commit), so it can model a crash at an
// exact journal boundary.
func durableTrace(t *testing.T, fail func(durableOp) error) (*[]string, func()) {
	t.Helper()
	var trace []string
	durableHook = func(op durableOp) error {
		if op.Done && op.Err == nil {
			trace = append(trace, op.Kind+" "+op.Label)
		}
		if fail != nil {
			return fail(op)
		}
		return nil
	}
	stop := func() { durableHook = nil }
	t.Cleanup(stop)
	return &trace, stop
}

// requireDurableBefore checks that name was created, its data fsynced and its
// directory fsynced, in that order, within the first n trace entries.
func requireDurableBefore(t *testing.T, trace []string, n int, name, dir string) {
	t.Helper()
	if n < 0 || n > len(trace) {
		t.Fatalf("action never ran or trace too short: %d of %d", n, len(trace))
	}
	want := []string{"create exclusive:" + name, "fsync exclusive:" + name, "dirfsync dir:" + dir}
	at := 0
	for _, op := range trace[:n] {
		if at < len(want) && op == want[at] {
			at++
		}
	}
	if at != len(want) {
		t.Fatalf("%s not durable before the action: %q", name, trace[:n])
	}
}

func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, e := json.Marshal(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := json.Marshal(b)
	if e != nil {
		t.Fatal(e)
	}
	return string(x) == string(y)
}

func TestSEC15ExecGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(map[bool]string{false: "historical", true: "live-session"}[live], func(t *testing.T) {
			m, b, c, s := execFixture(t)
			g := execGrant(t, c, s)
			trace, stop := durableTrace(t, nil)
			sent := -1
			b.run = func(context.Context) (guestprotocol.Response, error) {
				sent = len(*trace)
				return guestprotocol.Response{Version: 1, ID: c.ExecID, Exec: &guestprotocol.ExecResult{ExitCode: 0, Stdout: []byte("once")}}, nil
			}
			first, e := m.Exec(context.Background(), c, g, s.PublicKey())
			stop()
			if e != nil || first.Status != "completed" || string(first.Stdout) != "once" || b.calls != 1 {
				t.Fatal(first, e, b.calls)
			}
			// The consumed-grant record is durable before the guest is asked.
			requireDurableBefore(t, *trace, sent, c.ExecID+".intent.json", "guest-exec")
			next := &execBackendFake{}
			n := restartedHelper(t, m, live, next)
			for i := 0; i < 2; i++ {
				replay, e := n.Exec(context.Background(), c, g, s.PublicKey())
				if e != nil || !sameJSON(t, first, replay) {
					t.Fatal("replay", i, replay, e)
				}
			}
			if b.calls != 1 || next.calls != 0 {
				t.Fatal("replayed grant re-ran the command", b.calls, next.calls)
			}
		})
	}
}

func TestSEC15ExecReplayAfterCrashAroundTheAction(t *testing.T) {
	for _, crash := range []string{"after-intent", "after-send"} {
		for _, live := range []bool{false, true} {
			t.Run(crash+map[bool]string{false: "/historical", true: "/live-session"}[live], func(t *testing.T) {
				m, b, c, s := execFixture(t)
				g := execGrant(t, c, s)
				target := "dirfsync dir:guest-exec"
				if crash == "after-send" {
					target = "create exclusive:" + c.ExecID + ".result.json"
				}
				crashed := false
				_, stop := durableTrace(t, func(op durableOp) error {
					// The first matching operation after the intent is the crash point.
					if !crashed && op.Kind+" "+op.Label == target && op.Done == (crash == "after-intent") {
						if crash == "after-intent" {
							if _, e := os.Lstat(filepath.Join(m.p.Workspace, "guest-exec", c.ExecID+".intent.json")); e != nil {
								return nil
							}
						}
						crashed = true
						return errors.New("simulated crash")
					}
					return nil
				})
				if _, e := m.Exec(context.Background(), c, g, s.PublicKey()); e == nil {
					t.Fatal("crash not reported")
				}
				stop()
				want := 0
				if crash == "after-send" {
					want = 1
				}
				if !crashed || b.calls != want {
					t.Fatal("crash point", crashed, b.calls)
				}
				next := &execBackendFake{}
				n := restartedHelper(t, m, live, next)
				for i := 0; i < 2; i++ {
					r, e := n.Exec(context.Background(), c, g, s.PublicKey())
					if e != nil || r.Status != "unknown" || r.ErrorCode != "intent_without_result" || len(r.Stdout)+len(r.Stderr) != 0 {
						t.Fatal("replay after crash", i, r, e)
					}
				}
				if b.calls != want || next.calls != 0 {
					t.Fatal("replay after crash resent", b.calls, next.calls)
				}
			})
		}
	}
}

func TestSEC15ExpiredExecGrantRefusedAfterRestart(t *testing.T) {
	m, b, c, s := execFixture(t)
	g := execGrant(t, c, s)
	if _, e := m.Exec(context.Background(), c, g, s.PublicKey()); e != nil || b.calls != 1 {
		t.Fatal(e, b.calls)
	}
	hash, _ := c.SHA256()
	expired, e := s.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
	if e != nil {
		t.Fatal(e)
	}
	fresh := c
	fresh.ExecID = strings.Repeat("9", 32)
	freshHash, _ := fresh.SHA256()
	expiredFresh, e := s.SignExec(freshHash, fresh.NodeID, fresh.NodeGenerationSHA256, fresh.StartOperationID, fresh.ExecID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
	if e != nil {
		t.Fatal(e)
	}
	next := &execBackendFake{}
	n := restartedHelper(t, m, true, next)
	// Expiry refuses before the journal is read: not even the recorded
	// output is returned for an expired grant.
	if r, e := n.Exec(context.Background(), c, expired, s.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || r.Status != "" || len(r.Stdout) != 0 {
		t.Fatal("expired consumed grant", r, e)
	}
	if r, e := n.Exec(context.Background(), fresh, expiredFresh, s.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || r.Status != "" {
		t.Fatal("expired unconsumed grant", r, e)
	}
	if _, e := os.Lstat(filepath.Join(m.p.Workspace, "guest-exec", fresh.ExecID+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("expired grant left an intent", e)
	}
	if b.calls != 1 || next.calls != 0 {
		t.Fatal("expired grant ran", b.calls, next.calls)
	}
}

// orderedFileBackend notes how much of the journal trace existed when the
// file operation itself (not the readiness probe) reached the guest.
type orderedFileBackend struct {
	*fileBackendFake
	trace *[]string
	sent  int
}

func (b *orderedFileBackend) Exec(ctx context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
	if r.Op == "file" && b.sent < 0 {
		b.sent = len(*b.trace)
	}
	return b.fileBackendFake.Exec(ctx, r)
}

func TestSEC15FileGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(map[bool]string{false: "historical", true: "live-session"}[live], func(t *testing.T) {
			m, b, c, s := fileFixture(t)
			g := fileGrant(t, c, s)
			trace, stop := durableTrace(t, nil)
			ordered := &orderedFileBackend{fileBackendFake: b, trace: trace, sent: -1}
			m.session = ordered
			first, e := m.File(context.Background(), c, g, s.PublicKey())
			stop()
			if e != nil || first.Status != "completed" || b.sends != 1 {
				t.Fatal(first, e, b.sends)
			}
			requireDurableBefore(t, *trace, ordered.sent, c.FileID+".intent.json", "guest-files")
			next := &fileBackendFake{}
			n := restartedHelper(t, m, live, next)
			for i := 0; i < 2; i++ {
				again, e := n.File(context.Background(), c, g, s.PublicKey())
				if e != nil || !sameJSON(t, first, again) {
					t.Fatal("replay", i, again, e)
				}
			}
			if b.sends != 1 || next.sends != 0 {
				t.Fatal("replayed grant re-sent the file", b.sends, next.sends)
			}
			hash, _ := c.SHA256()
			expired, e := s.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC().Add(-executiongrant.MaxLifetime-time.Second))
			if e != nil {
				t.Fatal(e)
			}
			if r, e := n.File(context.Background(), c, expired, s.PublicKey()); !errors.Is(e, executiongrant.ErrInvalid) || r.Status != "" {
				t.Fatal("expired file grant", r, e)
			}
		})
	}
}

func TestSEC15FileReplayAfterCrashBeforeTheAction(t *testing.T) {
	m, b, c, s := fileFixture(t)
	g := fileGrant(t, c, s)
	crashed := false
	_, stop := durableTrace(t, func(op durableOp) error {
		if !crashed && op.Done && op.Kind == "dirfsync" && op.Label == "dir:guest-files" {
			if _, e := os.Lstat(filepath.Join(m.p.Workspace, "guest-files", c.FileID+".intent.json")); e == nil {
				crashed = true
				return errors.New("simulated crash")
			}
		}
		return nil
	})
	if _, e := m.File(context.Background(), c, g, s.PublicKey()); e == nil || !crashed {
		t.Fatal("crash not reported", e, crashed)
	}
	stop()
	next := &fileBackendFake{}
	n := restartedHelper(t, m, true, next)
	r, e := n.File(context.Background(), c, g, s.PublicKey())
	if e != nil || r.Status != "unknown" || r.ErrorCode != "intent_without_result" || b.sends != 0 || next.sends != 0 {
		t.Fatal("replay after crash", r, e, b.sends, next.sends)
	}
}

// A start grant names one operation. After the run stopped, a restarted
// helper answers the replayed start with the terminal journal record and
// never relaunches; an unfinished start (crash after the intent) is refused as
// recovery-required, never adopted or relaunched.
func TestSEC15StartReplayAcrossHelperRestart(t *testing.T) {
	for _, complete := range []bool{true, false} {
		t.Run(map[bool]string{true: "stopped", false: "crash-after-intent"}[complete], func(t *testing.T) {
			m := persistentFixture(t)
			expected := historyFixture(t, m, complete)
			n := restartedHelper(t, m, false, nil)
			for i := 0; i < 2; i++ {
				r, e := n.Start(context.Background(), testID, expected.CommandSHA256)
				if complete && (e != nil || !sameJSON(t, r, expected)) {
					t.Fatal("terminal replay", r, e)
				}
				if !complete && !errors.Is(e, ErrRecoveryRequired) {
					t.Fatal("unfinished replay", r, e)
				}
				if n.session != nil {
					t.Fatal("replayed start launched a runtime")
				}
			}
			if _, e := n.Start(context.Background(), testID, strings.Repeat("b", 64)); !errors.Is(e, ErrProfileConflict) && complete {
				t.Fatal("changed command accepted", e)
			}
		})
	}
}

// A delete grant names one delete operation. A restarted helper returns the
// recorded receipt for the replay and refuses another delete operation for
// the same run; after a crash between the deletion intent and the receipt the
// same delete operation completes once and no other one may.
func TestSEC15DeleteReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "completed", true: "crash-before-receipt"}[crash], func(t *testing.T) {
			m, r, work := deletionFixture(t)
			id := strings.Repeat("d", 32)
			var receipt DeleteReceipt
			if crash {
				crashed := false
				_, stop := durableTrace(t, func(op durableOp) error {
					if !crashed && !op.Done && op.Label == "exclusive:"+testID+".receipt.json" {
						crashed = true
						return errors.New("simulated crash")
					}
					return nil
				})
				if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, id); e == nil {
					t.Fatal("crash not reported")
				}
				stop()
				if !crashed {
					t.Fatal("deletion receipt never written; update the crash point")
				}
			} else {
				var e error
				if receipt, e = m.Delete(context.Background(), testID, r.CommandSHA256, id); e != nil || !receipt.Valid() {
					t.Fatal(receipt, e)
				}
			}
			n := restartedHelper(t, m, false, nil)
			if _, e := n.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("e", 32)); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("second delete operation accepted after restart", e)
			}
			again, e := n.Delete(context.Background(), testID, r.CommandSHA256, id)
			if e != nil || !again.Valid() || (!crash && again != receipt) {
				t.Fatal("replay", again, e)
			}
			if _, e = os.Lstat(work); !os.IsNotExist(e) {
				t.Fatal("retained disks", e)
			}
			if third, e := n.Delete(context.Background(), testID, r.CommandSHA256, id); e != nil || third != again {
				t.Fatal("receipt not stable", third, e)
			}
		})
	}
}

// restartedFleet models a helper restart for the checkpoint-transition
// routes: every prepared session (and the owner flock it held) is gone, and
// only the fleet directory and the owner workspaces survive.
func restartedFleet(t *testing.T, old *PersistentFleet) *PersistentFleet {
	t.Helper()
	old.mu.Lock()
	sessions := make([]*checkpointTransitionResumeSession, 0, len(old.transitionResumeSessions))
	for _, s := range old.transitionResumeSessions {
		sessions = append(sessions, s)
	}
	old.mu.Unlock()
	for _, s := range sessions {
		s.mu.Lock()
		s.closeLocked()
		s.mu.Unlock()
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	old.closed = true
	managers := map[string]*PersistentManager{}
	for owner, m := range old.managers {
		m.mu.Lock()
		m.closed = true
		m.releaseLock()
		managers[owner] = &PersistentManager{ctx: context.Background(), p: m.p}
		m.mu.Unlock()
	}
	return &PersistentFleet{ctx: context.Background(), p: old.p, dir: old.dir, limits: old.limits, managers: managers, qualification: &qualificationLane{profile: old.qualification.profile}}
}

// The checkpoint-transition preparation grant lives up to 5-10 minutes
// (threat model §5.9). Its preparation is an in-memory session with a random
// id; the execution grant binds that id. Across a restart the execution
// grant names a session the new helper never prepared, a replayed
// preparation yields a different session that the old execution grant
// cannot bind, and once the target route was consumed the replayed
// preparation is refused outright.
func TestSEC15CheckpointTransitionGrantReplayAcrossHelperRestart(t *testing.T) {
	f, c, public, observe, signer := transitionProtectedPreparationSignedFixture(t, nil)
	now := time.Now().UTC()
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
	prep, err := f.prepareTransitionResumeObserved(ctx, q, public, observe)
	if err != nil || !prep.ValidFor(q) {
		t.Fatal("prepare", err)
	}
	e := TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
	signed := time.Now().UTC()
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, signed, signed.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	if !a.ValidAt(public, time.Now().UTC()) {
		t.Fatal("invalid authorization fixture")
	}
	refusedSession := func(g *PersistentFleet, what string) {
		t.Helper()
		_, err := g.ExecuteTransitionResume(context.Background(), a)
		if cause := TransitionResumeFailureCause(err); !errors.Is(err, ErrRecoveryRequired) || cause.Stage != "transition_session" {
			t.Fatalf("%s: execution replay %v cause %+v", what, err, cause)
		}
		if _, err := os.Lstat(filepath.Join(g.dir, c.Identity.OperationID+".json")); !os.IsNotExist(err) {
			t.Fatalf("%s: execution replay created the target route: %v", what, err)
		}
	}
	g := restartedFleet(t, f)
	refusedSession(g, "after restart")
	again, err := g.prepareTransitionResumeObserved(ctx, q, public, observe)
	if err != nil || !again.ValidFor(q) || again.SessionID == prep.SessionID {
		t.Fatal("replayed preparation", err, again.SessionID == prep.SessionID)
	}
	refusedSession(g, "after replayed preparation")
	// Model a consumed execution: its durable target route record exists.
	entries, err := g.entries()
	if err != nil {
		t.Fatal(err)
	}
	route, ok := entries[c.Manifest.Source.StartOperationID]
	if !ok {
		t.Fatal("missing source route")
	}
	route.OperationID = c.Identity.OperationID
	route.CommandSHA256 = c.SHA256()
	h := restartedFleet(t, g)
	if err := writeExclusive(h.dir, route.OperationID+".json", route); err != nil {
		t.Fatal(err)
	}
	if _, err := h.entries(); err != nil {
		t.Fatal("consumed route fixture", err)
	}
	_, err = h.prepareTransitionResumeObserved(ctx, q, public, observe)
	if cause := TransitionResumeFailureCause(err); !errors.Is(err, ErrRecoveryRequired) || cause.Stage != "transition_route" {
		t.Fatalf("preparation replay after consumption: %v cause %+v", err, cause)
	}
	h.mu.Lock()
	open := len(h.transitionResumeSessions)
	h.mu.Unlock()
	if open != 0 {
		t.Fatal("refused preparation left a session")
	}
}

// The durable launch claim alone refuses a replayed execution authorization
// on a helper whose memory is new: the on-disk fixture is a transition that
// already launched (its execution, intent and resumed records exist), and a
// fresh manager over that workspace never reaches the backend start.
func TestSEC15TransitionLaunchClaimRefusesReplayAfterRestart(t *testing.T) {
	launched, old, _ := transitionExecutionOnDiskFixture(t, true)
	c := old.Command
	m := restartedHelper(t, launched, false, nil)
	pins, err := pinTransitionPayload(context.Background(), m.p.Workspace, c.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer pins.Close()
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	now := time.Now().UTC()
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), SourceProvenanceSHA256: c.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: c.Evidence.Target.Root.hash(), CurrentLaneSHA256: c.Evidence.Target.Qualification.hash(), PayloadInventorySHA256: pins.InventorySHA256(), PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	verify := func(claimed bool) error {
		if !a.ValidAt(signer.PublicKey(), time.Now().UTC()) {
			return ErrRecoveryRequired
		}
		return transitionLaunchSourceFence(context.Background(), m.p, c, claimed)
	}
	starts := 0
	start := func(context.Context, Profile, TransitionResumeCommand, *transitionPayloadPins, func(context.Context) error) (persistentBackend, error) {
		starts++
		return nil, errors.New("replay reached the backend start")
	}
	// The identical authorization the launch recorded. Its grant validity is
	// deliberately not re-checked here, so only the durable claim and source
	// fence stand between the replay and a second launch.
	raw, err := os.ReadFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Identity.OperationID+".transition-execution.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded TransitionExecutionAuthorization
	if err = decode(raw, &recorded); err != nil {
		t.Fatal(err)
	}
	fenceOnly := func(claimed bool) error { return transitionLaunchSourceFence(context.Background(), m.p, c, claimed) }
	for i := 0; i < 2; i++ {
		for name, attempt := range map[string]struct {
			a      TransitionExecutionAuthorization
			verify func(bool) error
		}{"recorded": {recorded, fenceOnly}, "other": {a, verify}} {
			_, err = m.executeTransitionResumeLocked(context.Background(), attempt.a, pins, attempt.verify, start)
			if cause := TransitionResumeFailureCause(err); !errors.Is(err, ErrRecoveryRequired) || cause.Class != "recovery_required" {
				t.Fatal("replayed launch", name, i, err, cause)
			}
		}
	}
	if starts != 0 {
		t.Fatal("replayed launch started a runtime", starts)
	}
}

// A stop grant names one stop operation. After the authorized stop, a
// restarted helper answers the identical replay with the journaled terminal
// record (with its shutdown proof) and never reaches a backend; another stop
// operation for the same start is refused.
func TestSEC15StopGrantReplayAcrossHelperRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned journals")
	}
	m := persistentFixture(t)
	s := observationFixture()
	s.ProfileSHA256 = profileHash(m.p)
	m.active = s
	dir := filepath.Join(m.p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	intent := s
	intent.State = "starting"
	intent.GuestBootID = ""
	intent.Evidence = Evidence{}
	if err := writeExclusive(dir, s.OperationID+".intent.json", intent); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, s.OperationID+".started.json", s); err != nil {
		t.Fatal(err)
	}
	lock, err := persistentLock(m.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	backend := &authorizedShutdownFake{}
	m.session = backend
	stopID := strings.Repeat("d", 32)
	first, err := m.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, stopID)
	if err != nil || first.Shutdown == nil || first.Shutdown.StopOperationID != stopID || backend.calls != 1 {
		t.Fatal(first, err, backend.calls)
	}
	n := restartedHelper(t, m, false, nil)
	for i := 0; i < 2; i++ {
		replay, err := n.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, stopID)
		if err != nil || !sameJSON(t, first, replay) {
			t.Fatal("replay", i, replay, err)
		}
	}
	if _, err = n.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, strings.Repeat("f", 32)); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("other stop operation accepted after restart", err)
	}
	if backend.calls != 1 || n.session != nil {
		t.Fatal("replayed stop reached a backend", backend.calls, n.session)
	}
}

// An exec-job start grant names one job. A restarted helper that holds a
// live session to the same guest answers the replayed start grant by
// observing the job; it never sends a second start frame. After a crash
// between the durable job intent and the start frame, the replay observes a
// job the guest never saw (job_not_found) and still never sends the start.
func TestSEC15ExecJobStartGrantReplayAcrossHelperRestart(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "started", true: "crash-after-intent"}[crash], func(t *testing.T) {
			guest := &fakeJobGuest{}
			m, c, s := jobFixture(t, guest)
			start := jobGrant(t, s, guestexecjob.ActionStart, c)
			startFrames := func() int {
				n := 0
				for _, op := range guest.ops() {
					if op == "exec_job_start" {
						n++
					}
				}
				return n
			}
			want := 1
			if crash {
				want = 0
				crashed := false
				_, stop := durableTrace(t, func(op durableOp) error {
					if !crashed && op.Done && op.Kind == "dirfsync" && op.Label == "dir:guest-exec-jobs" {
						if _, e := os.Lstat(filepath.Join(m.p.Workspace, "guest-exec-jobs", c.JobID+".json")); e == nil {
							crashed = true
							return errors.New("simulated crash")
						}
					}
					return nil
				})
				if _, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey()); e == nil || !crashed {
					t.Fatal("crash not reported", e, crashed)
				}
				stop()
			} else if o, e := m.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey()); e != nil || o.State != guestexecjob.StateRunning {
				t.Fatalf("start: %+v %v", o, e)
			}
			if startFrames() != want {
				t.Fatal("start frames before restart", startFrames())
			}
			next := &jobSession{persistentSession: persistentSession{vsock: m.session.(*jobSession).vsock}}
			n := restartedHelper(t, m, true, next)
			for i := 0; i < 2; i++ {
				o, e := n.ExecJob(context.Background(), guestexecjob.ActionStart, c, start, s.PublicKey())
				if !crash && (e != nil || o.State != guestexecjob.StateRunning || o.ValidateFor(c) != nil) {
					t.Fatalf("replay %d: %+v %v", i, o, e)
				}
				if crash && (e != nil || o.State != guestexecjob.StateUnknown || o.ErrorCode != guestexecjob.ErrorJobNotFound) {
					t.Fatalf("replay after crash %d: %+v %v", i, o, e)
				}
			}
			if startFrames() != want || guest.starts != want {
				t.Fatal("replayed start grant resent the start", startFrames(), guest.starts)
			}
		})
	}
}
