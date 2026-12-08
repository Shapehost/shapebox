//go:build linux

package hostruntime

// SEC-15 part 3: replay of the checkpoint preparation scopes across a helper
// restart. These grants live up to 5 minutes (ordinary-resume recovery,
// repair, disposal and cleanup) or 10 minutes (transition ambiguous,
// ambiguous disposal, disposal, predecessor disposal and terminal, resume
// disposal and resume retirement), the longest of any grant.
//
// The restart model is the one in grant_replay_restart_linux_test.go
// (restartedFleet): every prepared session, and the owner flock it held, is
// gone; only the fleet directory and the owner workspaces survive, plus the
// fleet's configured recovery policies (they are loaded from configuration at
// start, not held as request state). Crash points use durableHook. Each replay
// compares the bytes of every file under the owner workspace and the fleet
// directory before and after.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// restartedCheckpointFleet closes every prepared checkpoint session of old,
// releases its owner flocks and returns a fleet that shares only the fleet
// directory, the owner workspaces and the configured policies.
func restartedCheckpointFleet(t *testing.T, old *PersistentFleet) *PersistentFleet {
	t.Helper()
	var closers []func()
	add := func(mu sync.Locker, closeLocked func()) {
		closers = append(closers, func() { mu.Lock(); closeLocked(); mu.Unlock() })
	}
	old.mu.Lock()
	for _, s := range old.ordinaryDisposalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.ordinaryCleanupSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionPredecessorDisposalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionResumeSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionAmbiguousDisposalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionDisposalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionAmbiguousSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionNeverSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.transitionTerminalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.resumeDisposalSessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.ordinaryRecoverySessions {
		add(&s.mu, s.closeLocked)
	}
	for _, s := range old.resumeRetirementSessions {
		add(&s.mu, s.closeLocked)
	}
	old.mu.Unlock()
	for _, c := range closers {
		c()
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
	n := &PersistentFleet{ctx: context.Background(), p: old.p, dir: old.dir, limits: old.limits, managers: managers, ordinaryRecoveryPolicy: old.ordinaryRecoveryPolicy, resumeRetirementPolicy: old.resumeRetirementPolicy}
	if old.qualification != nil {
		n.qualification = &qualificationLane{profile: old.qualification.profile}
	}
	return n
}

// sec15TreeDigest maps every path under roots to its type and content digest.
func sec15TreeDigest(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) && path == root {
					return nil
				}
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			switch {
			case d.IsDir():
				out[path] = "dir " + info.Mode().String()
			case d.Type()&fs.ModeSymlink != 0:
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				out[path] = "link " + target
			case d.Type().IsRegular():
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(raw)
				out[path] = fmt.Sprintf("file %s %d %s", info.Mode(), len(raw), hex.EncodeToString(sum[:]))
			default:
				out[path] = "other " + info.Mode().String()
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func requireSameTree(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for path, v := range before {
		if after[path] != v {
			t.Fatalf("%s changed %s: %q -> %q", what, path, v, after[path])
		}
	}
	for path, v := range after {
		if _, ok := before[path]; !ok {
			t.Fatalf("%s created %s (%s)", what, path, v)
		}
	}
}

// sec15PrepCase is one preparation scope over one fixture. prepare runs the
// real preparation for one exact request window and returns the execution
// that a fresh execution grant would authorize; execute runs it.
type sec15PrepCase struct {
	f       *PersistentFleet
	roots   []string
	prepare func(f *PersistentFleet, issued, expires time.Time) (any, error)
	execute func(f *PersistentFleet, e any) (string, error)
	lookup  func(f *PersistentFleet) (string, bool, error)
	session func(e any) string
	// existing, when set, reports the recorded result a preparation
	// announces (existing_result_sha256); its execution must return exactly
	// that result.
	existing func(e any) string
	// rebooted, when set, prepares the same request on a host whose current
	// compatibility observation has another boot id.
	rebooted func(f *PersistentFleet, issued, expires time.Time) error
	// crashRefuses: after a crash past the first record, the replayed
	// preparation and execution refuse (the ordinary-resume families continue
	// a recorded execution only through an explicit repair); otherwise they
	// finish the same operation once.
	crashRefuses bool
}

func sec15Roots(f *PersistentFleet, owner string) []string {
	return []string{f.managers[owner].p.Workspace, f.dir}
}

func sec15RebootedCompatibility(c checkpoint.Compatibility) checkpoint.Compatibility {
	c.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
	return c
}

func sec15OrdinaryRecoveryCase(t *testing.T) *sec15PrepCase {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareOrdinaryResumeRecovery(context.Background(), OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}, public)
			return OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			e := x.(OrdinaryResumeRecoveryExecution)
			r, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e)
			if err == nil && !e.AcceptsResult(r) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeRecovery(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:      func(x any) string { return x.(OrdinaryResumeRecoveryExecution).Preparation.SessionID },
		crashRefuses: true,
	}
}

func sec15OrdinaryRepairCase(t *testing.T) *sec15PrepCase {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	// The repair continues an original execution that was prepared and never
	// delivered (TestOrdinaryRepairBeforeOriginalExecutionDelivery).
	now := time.Now().UTC()
	prep, err := f.PrepareOrdinaryResumeRecovery(context.Background(), OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(ordinaryLapsedPreparation)}, public)
	if err != nil {
		t.Fatal(err)
	}
	original := OrdinaryResumeRecoveryExecution{Command: c, Preparation: prep}
	// The test's own preparations must not meet this session's locks.
	awaitOrdinarySessionReleased(t, f, c.Resume.Manifest.Source.DiskOwnerOperationID, prep.SessionID)
	repair := repairDiskCommand(c, 1, strings.Repeat("8", 32), "", original.SHA256())
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			q := OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: repair, Request: OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}}
			p, err := f.PrepareOrdinaryResumeRecoveryRepair(context.Background(), q, public)
			return OrdinaryResumeRecoveryRepairExecution{Repair: repair, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			e := x.(OrdinaryResumeRecoveryRepairExecution)
			r, err := f.ExecuteOrdinaryResumeRecoveryRepair(context.Background(), e)
			if err == nil && !e.AcceptsResult(r) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeRecoveryRepair(context.Background(), repair)
			return r.SHA256(), found, err
		},
		session: func(x any) string {
			return x.(OrdinaryResumeRecoveryRepairExecution).Preparation.Preparation.SessionID
		},
		crashRefuses: true,
	}
}

func sec15OrdinaryDisposalCase(t *testing.T) *sec15PrepCase {
	f, c := ordinaryDisposalDiskFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareOrdinaryResumeDisposal(context.Background(), OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires})
			return OrdinaryResumeDisposalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			e := x.(OrdinaryResumeDisposalExecution)
			r, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), e)
			if err == nil && (!e.AcceptsResult(r) || !r.ValidFor(c)) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:      func(x any) string { return x.(OrdinaryResumeDisposalExecution).Preparation.SessionID },
		crashRefuses: true,
	}
}

func sec15OrdinaryCleanupCase(t *testing.T) *sec15PrepCase {
	f, c := ordinaryCleanupDiskFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareOrdinaryResumeCleanup(context.Background(), OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires})
			return OrdinaryResumeCleanupExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			e := x.(OrdinaryResumeCleanupExecution)
			r, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), e)
			if err == nil && (!e.AcceptsResult(r) || !r.ValidFor(c)) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:      func(x any) string { return x.(OrdinaryResumeCleanupExecution).Preparation.SessionID },
		crashRefuses: true,
	}
}

func sec15TransitionAmbiguousCase(t *testing.T) *sec15PrepCase {
	f, c, public := transitionAmbiguousFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			return prepareTransitionAmbiguousRequest(f, TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}, public)
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.ExecuteTransitionAmbiguous(context.Background(), x.(TransitionAmbiguousExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupTransitionAmbiguous(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(TransitionAmbiguousExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(TransitionAmbiguousExecution).Preparation.ExistingResultSHA256 },
	}
}

func sec15TransitionAmbiguousDisposalCase(t *testing.T) *sec15PrepCase {
	f, c, public := transitionAmbiguousDisposalFixture(t)
	resources := func(ctx context.Context, p Profile, command TransitionAmbiguousDisposalCommand, drain bool) error {
		// As in prepareTransitionAmbiguousDisposalFixture: only the privileged
		// cgroup/network drain is injected.
		release, err := pinCheckpointRecoveryBackingLocation(ctx, p, command.Retirement.Command.Prepared, command.Retirement.Command.Execution.Request.Command.Manifest, true)
		if err != nil {
			return err
		}
		release()
		return nil
	}
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Retirement.Command.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.prepareTransitionAmbiguousDisposal(context.Background(), TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}, public, resources)
			return TransitionAmbiguousDisposalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.DisposeTransitionAmbiguousCopy(context.Background(), x.(TransitionAmbiguousDisposalExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupTransitionAmbiguousDisposal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(TransitionAmbiguousDisposalExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(TransitionAmbiguousDisposalExecution).Preparation.ExistingResultSHA256 },
	}
}

func sec15TransitionDisposalCase(t *testing.T) *sec15PrepCase {
	f, c := transitionDisposalFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareTransitionDisposal(context.Background(), TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires})
			return TransitionDisposalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.DisposeTransitionCopy(context.Background(), x.(TransitionDisposalExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupTransitionDisposal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(TransitionDisposalExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(TransitionDisposalExecution).Preparation.ExistingResultSHA256 },
	}
}

func sec15TransitionPredecessorCase(t *testing.T) *sec15PrepCase {
	f, c := transitionPredecessorDiskFixture(t)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Transition.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareTransitionPredecessorDisposal(context.Background(), TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires})
			return TransitionPredecessorDisposalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.DisposeTransitionPredecessorCopy(context.Background(), x.(TransitionPredecessorDisposalExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupTransitionPredecessorDisposal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(TransitionPredecessorDisposalExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(TransitionPredecessorDisposalExecution).Preparation.ExistingResultSHA256 },
	}
}

func sec15TransitionTerminalCase(t *testing.T) *sec15PrepCase {
	f, c := transitionNeverFixture(t)
	prepareWith := func(f *PersistentFleet, issued, expires time.Time, compat checkpoint.Compatibility) (TransitionTerminalPreparation, error) {
		observe := func(context.Context, Profile) (checkpoint.Compatibility, error) { return compat, nil }
		return f.prepareTransitionNeverTerminal(context.Background(), TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}, hjTerminalAudit(f, c), observe)
	}
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := prepareWith(f, issued, expires, c.Resume.CurrentCompatibility)
			return TransitionTerminalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.executeTransitionNeverTerminal(context.Background(), x.(TransitionTerminalExecution), nil)
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupTransitionTerminal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(TransitionTerminalExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(TransitionTerminalExecution).Preparation.ExistingResultSHA256 },
		rebooted: func(f *PersistentFleet, issued, expires time.Time) error {
			_, err := prepareWith(f, issued, expires, sec15RebootedCompatibility(c.Resume.CurrentCompatibility))
			return err
		},
	}
}

func sec15ResumeDisposalCase(t *testing.T) *sec15PrepCase {
	f, c := resumeDisposalFleetFixture(t, false)
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := f.PrepareCheckpointResumeDisposal(context.Background(), CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires})
			return CheckpointResumeDisposalExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.DisposeCheckpointResume(context.Background(), x.(CheckpointResumeDisposalExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(CheckpointResumeDisposalExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(CheckpointResumeDisposalExecution).Preparation.ExistingResultSHA256 },
	}
}

func sec15ResumeRetirementCase(t *testing.T) *sec15PrepCase {
	f, c := claimedRetirementFleetFixture(t)
	prepareWith := func(f *PersistentFleet, issued, expires time.Time, compat checkpoint.Compatibility) (CheckpointResumeRetirementPreparation, error) {
		observe := func(context.Context, Profile) (checkpoint.Compatibility, error) { return compat, nil }
		return f.prepareCheckpointResumeRetirement(context.Background(), CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: issued, ExpiresAt: expires}, func(CheckpointResumeRetirementPolicy) bool { return true }, observe)
	}
	return &sec15PrepCase{
		f: f, roots: sec15Roots(f, c.Resume.Manifest.Source.DiskOwnerOperationID),
		prepare: func(f *PersistentFleet, issued, expires time.Time) (any, error) {
			p, err := prepareWith(f, issued, expires, c.Resume.CurrentCompatibility)
			return CheckpointResumeRetirementExecution{Command: c, Preparation: p}, err
		},
		execute: func(f *PersistentFleet, x any) (string, error) {
			r, err := f.RetireCheckpointResume(context.Background(), x.(CheckpointResumeRetirementExecution))
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid result")
			}
			return r.SHA256(), err
		},
		lookup: func(f *PersistentFleet) (string, bool, error) {
			r, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
			return r.SHA256(), found, err
		},
		session:  func(x any) string { return x.(CheckpointResumeRetirementExecution).Preparation.SessionID },
		existing: func(x any) string { return x.(CheckpointResumeRetirementExecution).Preparation.ExistingResultSHA256 },
		rebooted: func(f *PersistentFleet, issued, expires time.Time) error {
			_, err := prepareWith(f, issued, expires, sec15RebootedCompatibility(c.Resume.CurrentCompatibility))
			return err
		},
	}
}

var sec15PrepScopes = []struct {
	name  string
	build func(*testing.T) *sec15PrepCase
}{
	{"ordinary-recovery", sec15OrdinaryRecoveryCase},
	{"ordinary-recovery-repair", sec15OrdinaryRepairCase},
	{"ordinary-disposal", sec15OrdinaryDisposalCase},
	{"ordinary-cleanup", sec15OrdinaryCleanupCase},
	{"transition-ambiguous", sec15TransitionAmbiguousCase},
	{"transition-ambiguous-disposal", sec15TransitionAmbiguousDisposalCase},
	{"transition-disposal", sec15TransitionDisposalCase},
	{"transition-predecessor-disposal", sec15TransitionPredecessorCase},
	{"transition-terminal", sec15TransitionTerminalCase},
	{"resume-disposal", sec15ResumeDisposalCase},
	{"resume-retirement", sec15ResumeRetirementCase},
}

// awaitFleetSessionsClosed waits until no preparation session of f is open.
// Each session is closed by its own goroutine once its deadline passes (or
// by its execution) and removed from the fleet only after it has released
// its locks, so an empty set of sessions means the next preparation cannot
// be refused as busy because of a lapsed one.
func awaitFleetSessionsClosed(t *testing.T, f *PersistentFleet) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(5 * time.Millisecond) {
		f.mu.Lock()
		open := f.tenantNetworkSessionsInFlight()
		f.mu.Unlock()
		if !open {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a preparation session is still open a minute later")
		}
	}
}

// refusedReplay runs one execution that must be refused and checks that it
// changed no byte and recorded no result.
func (c *sec15PrepCase) refusedReplay(t *testing.T, f *PersistentFleet, e any, what string) {
	t.Helper()
	before := sec15TreeDigest(t, c.roots...)
	if _, err := c.execute(f, e); err == nil {
		t.Fatalf("%s: execution accepted", what)
	}
	requireSameTree(t, what, before, sec15TreeDigest(t, c.roots...))
}

// Every checkpoint preparation is an in-memory session with a random id that
// the execution grant binds, and it holds the owner flock until it is used or
// expires. A helper restart drops the session, so a valid execution for it is
// refused and changes nothing. A replayed preparation (the identical request,
// still inside its signed window) yields a session with another id, which the
// old execution cannot bind. Once the operation is consumed, a restarted
// helper answers the identical preparation and execution with the recorded
// result, or refuses, and writes nothing. An expired request is refused, and
// so is an execution whose preparation expired. The retirement and terminal
// preparations also refuse a host with another boot id.
func TestSEC15CheckpointPreparationReplayAcrossHelperRestart(t *testing.T) {
	for _, scope := range sec15PrepScopes {
		t.Run(scope.name, func(t *testing.T) {
			c := scope.build(t)
			now := time.Now().UTC()
			issued, expires := now, now.Add(4*time.Minute)

			// Expiry: a request that expired (and is otherwise valid: it does
			// not predate its command), and an execution whose preparation
			// lapsed before it was used.
			before := sec15TreeDigest(t, c.roots...)
			at := time.Now().UTC()
			time.Sleep(time.Until(at.Add(200*time.Millisecond)) + 50*time.Millisecond)
			if _, err := c.prepare(c.f, at, at.Add(200*time.Millisecond)); !errors.Is(err, ErrInvalid) {
				t.Fatal("expired preparation request", err)
			}
			requireSameTree(t, "expired preparation", before, sec15TreeDigest(t, c.roots...))
			short, err := c.prepare(c.f, time.Now().UTC(), time.Now().UTC().Add(3*time.Second))
			if err != nil {
				t.Fatal("short preparation", err)
			}
			time.Sleep(3*time.Second + 100*time.Millisecond)
			c.refusedReplay(t, c.f, short, "execution after its preparation expired")
			// The lapsed session is closed by a goroutine after its deadline;
			// the next preparation must not meet its locks (ErrBusy).
			awaitFleetSessionsClosed(t, c.f)
			if c.rebooted != nil {
				before = sec15TreeDigest(t, c.roots...)
				if err := c.rebooted(c.f, issued, expires); err == nil {
					t.Fatal("preparation accepted on a host with another boot id")
				}
				requireSameTree(t, "rebooted preparation", before, sec15TreeDigest(t, c.roots...))
			}

			e1, err := c.prepare(c.f, issued, expires)
			if err != nil {
				t.Fatal("prepare", err)
			}
			g := restartedCheckpointFleet(t, c.f)
			c.refusedReplay(t, g, e1, "execution after restart")
			if _, found, err := c.lookup(g); err != nil || found {
				t.Fatal("refused execution recorded a result", found, err)
			}
			before = sec15TreeDigest(t, c.roots...)
			e2, err := c.prepare(g, issued, expires)
			if err != nil {
				t.Fatal("replayed preparation", err)
			}
			requireSameTree(t, "replayed preparation after restart", before, sec15TreeDigest(t, c.roots...))
			if c.session(e2) == c.session(e1) {
				t.Fatal("replayed preparation reused the session id")
			}
			c.refusedReplay(t, g, e1, "old execution after replayed preparation")

			// Consume the operation once, through the replayed preparation.
			result, err := c.execute(g, e2)
			if err != nil {
				t.Fatal("execute", err)
			}
			if r, found, err := c.lookup(g); err != nil || !found || r != result {
				t.Fatal("lookup after execute", found, err)
			}
			after := sec15TreeDigest(t, c.roots...)

			h := restartedCheckpointFleet(t, g)
			trace, stop := durableTrace(t, nil)
			for i, e := range []any{e1, e2} {
				if _, err := c.execute(h, e); err == nil {
					t.Fatal("consumed execution accepted after restart", i)
				}
			}
			for i := 0; i < 2; i++ {
				e3, err := c.prepare(h, issued, expires)
				if err != nil {
					continue // refused outright
				}
				if c.existing != nil && c.existing(e3) == "" {
					t.Fatal("replayed preparation of a consumed operation announced no recorded result", i)
				}
				again, err := c.execute(h, e3)
				if c.existing != nil && (err != nil || again != result) {
					t.Fatal("recorded-result replay did not return the recorded result", i, err)
				}
				if err == nil && again != result {
					t.Fatal("replay produced another result", i)
				}
			}
			stop()
			noJournalWrites(t, *trace, "consumed replay")
			requireSameTree(t, "consumed replay", after, sec15TreeDigest(t, c.roots...))
			if r, found, err := c.lookup(h); err != nil || !found || r != result {
				t.Fatal("lookup after replay", found, err)
			}
		})
	}
}

// A crash right after the first published record of an execution (the
// commit is ambiguous: the record exists but the helper died before it saw
// the result). A restarted helper replays the identical preparation and
// execution. It either refuses and changes nothing, or finishes the same
// operation without recreating the record; a second replay after another
// restart returns the same result and writes nothing.
func TestSEC15CheckpointPreparationReplayAfterCrashAcrossHelperRestart(t *testing.T) {
	for _, scope := range sec15PrepScopes {
		t.Run(scope.name, func(t *testing.T) {
			c := scope.build(t)
			now := time.Now().UTC()
			issued, expires := now, now.Add(4*time.Minute)
			e, err := c.prepare(c.f, issued, expires)
			if err != nil {
				t.Fatal("prepare", err)
			}
			crashed := ""
			_, stop := durableTrace(t, func(op durableOp) error {
				// The first published record: an exclusive create, or the
				// rename or link that publishes a staged file. Staging files
				// are not records; a retry recreates them by design.
				published := op.Kind == "rename" || op.Kind == "link" || op.Kind == "create" && (strings.HasPrefix(op.Label, "exclusive:") || strings.HasPrefix(op.Label, "ownership:"))
				if crashed == "" && op.Done && op.Err == nil && published {
					crashed = op.Kind + " " + op.Label
					return errors.New("simulated crash after the first durable record")
				}
				return nil
			})
			_, err = c.execute(c.f, e)
			stop()
			if crashed == "" {
				t.Fatal("execution wrote no durable record", err)
			}
			if err == nil {
				t.Fatal("crash not reported")
			}
			post := sec15TreeDigest(t, c.roots...)
			g := restartedCheckpointFleet(t, c.f)
			trace, stop := durableTrace(t, nil)
			e2, err := c.prepare(g, issued, expires)
			var result string
			if err == nil {
				result, err = c.execute(g, e2)
			}
			stop()
			if (err != nil) != c.crashRefuses {
				t.Fatalf("replay after the crash at %s: refused=%v, want %v: %v", crashed, err != nil, c.crashRefuses, err)
			}
			if err != nil {
				noJournalWrites(t, *trace, "refused replay after crash")
				requireSameTree(t, "refused replay after crash", post, sec15TreeDigest(t, c.roots...))
				if _, found, _ := c.lookup(g); found {
					t.Fatal("refused replay recorded a result")
				}
				t.Logf("replay after the crash at %s refused: %v", crashed, err)
				return
			}
			for _, op := range *trace {
				if op == crashed {
					t.Fatalf("replay recreated the crashed record %s", crashed)
				}
			}
			if r, found, err := c.lookup(g); err != nil || !found || r != result {
				t.Fatal("lookup after completed replay", found, err)
			}
			done := sec15TreeDigest(t, c.roots...)
			h := restartedCheckpointFleet(t, g)
			trace, stop = durableTrace(t, nil)
			if e3, err := c.prepare(h, issued, expires); err == nil {
				if again, err := c.execute(h, e3); err == nil && again != result {
					t.Fatal("second replay produced another result")
				}
			}
			stop()
			noJournalWrites(t, *trace, "second replay after crash")
			requireSameTree(t, "second replay after crash", done, sec15TreeDigest(t, c.roots...))
			t.Logf("replay after the crash at %s completed once", crashed)
		})
	}
}
