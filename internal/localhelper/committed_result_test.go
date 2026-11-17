package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

func TestCommittedResultInstantUsesCompletionWithinIssuedWindow(t *testing.T) {
	issued := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	g := executiongrant.Grant{Payload: executiongrant.Payload{IssuedAt: issued, ExpiresAt: issued.Add(30 * time.Second)}}
	until := issued.Add(30 * time.Second)
	for _, tc := range []struct {
		name      string
		completed time.Time
		until     time.Time
		at        time.Time
		ok        bool
	}{
		{"fresh_in_window", issued.Add(29*time.Second + 975*time.Millisecond), until, issued.Add(29*time.Second + 975*time.Millisecond), true},
		{"at_issue", issued, until, issued, true},
		{"existing_receipt_replayed", issued.Add(-time.Hour), until, issued, true},
		{"at_grant_expiry", issued.Add(30 * time.Second), until, time.Time{}, false},
		{"after_grant_expiry", issued.Add(31 * time.Second), until, time.Time{}, false},
		{"after_execution_deadline", issued.Add(20 * time.Second), issued.Add(20 * time.Second), time.Time{}, false},
		{"zero", time.Time{}, until, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, ok := committedResultInstant(g, tc.completed, tc.until)
			if ok != tc.ok || ok && !at.Equal(tc.at) {
				t.Fatalf("at=%s ok=%v", at, ok)
			}
			called := false
			accepted := committedResultAuthorized(g, tc.completed, tc.until, func(v time.Time) error {
				called = true
				if !v.Equal(tc.at) {
					t.Fatalf("verified at %s, want %s", v, tc.at)
				}
				return nil
			})
			if accepted != tc.ok || called != tc.ok {
				t.Fatalf("accepted=%v called=%v", accepted, called)
			}
		})
	}
	if committedResultAuthorized(g, issued.Add(time.Second), until, func(time.Time) error { return executiongrant.ErrInvalid }) {
		t.Fatal("grant verification failure accepted")
	}
}

// lateCommit simulates an executor that durably commits its receipt inside the
// grant window and only returns after the grant has expired.
type lateCommit struct {
	mu         sync.Mutex
	expires    time.Time
	override   time.Time
	executions int
	committed  []byte
	// calibrate returns immediately; it measures handler cost only.
	calibrate bool
}

func (l *lateCommit) stamp(completed time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.executions++
	if !l.override.IsZero() {
		return l.override
	}
	return completed
}
func (l *lateCommit) finish(result any) {
	raw, _ := json.Marshal(result)
	l.mu.Lock()
	l.committed = raw
	expires := l.expires
	calibrate := l.calibrate
	l.mu.Unlock()
	if calibrate {
		return
	}
	time.Sleep(time.Until(expires) + 30*time.Millisecond)
}

type lateOrdinaryCleanup struct {
	*ordinaryCleanupHelperFake
	late *lateCommit
}

func (f *lateOrdinaryCleanup) ExecuteOrdinaryResumeCleanup(ctx context.Context, q hostruntime.OrdinaryResumeCleanupExecution) (hostruntime.OrdinaryResumeCleanupResult, error) {
	r, err := f.ordinaryCleanupHelperFake.ExecuteOrdinaryResumeCleanup(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.committed = &r
	f.late.finish(r)
	return r, err
}

type lateOrdinaryDisposal struct {
	*ordinaryDisposalHelperFake
	late *lateCommit
}

func (f *lateOrdinaryDisposal) ExecuteOrdinaryResumeDisposal(ctx context.Context, q hostruntime.OrdinaryResumeDisposalExecution) (hostruntime.OrdinaryResumeDisposalResult, error) {
	r, err := f.ordinaryDisposalHelperFake.ExecuteOrdinaryResumeDisposal(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.committed = &r
	f.late.finish(r)
	return r, err
}

type lateOrdinaryRecovery struct {
	*ordinaryHelperFake
	late *lateCommit
}

func (f *lateOrdinaryRecovery) ExecuteOrdinaryResumeRecovery(ctx context.Context, q hostruntime.OrdinaryResumeRecoveryExecution) (hostruntime.OrdinaryResumeRecoveryResult, error) {
	r, err := f.ordinaryHelperFake.ExecuteOrdinaryResumeRecovery(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.committed = &r
	f.late.finish(r)
	return r, err
}

type lateOrdinaryRepair struct {
	*ordinaryRepairHelperFake
	late *lateCommit
}

func (f *lateOrdinaryRepair) ExecuteOrdinaryResumeRecoveryRepair(ctx context.Context, e hostruntime.OrdinaryResumeRecoveryRepairExecution) (hostruntime.OrdinaryResumeRecoveryRepairResult, error) {
	r, err := f.ordinaryRepairHelperFake.ExecuteOrdinaryResumeRecoveryRepair(ctx, e)
	r.Recovery.CompletedAt = f.late.stamp(r.Recovery.CompletedAt)
	f.committed = &r
	f.late.finish(r)
	return r, err
}

type lateResumeDisposal struct {
	*disposalHelperFake
	late *lateCommit
}

func (f *lateResumeDisposal) DisposeCheckpointResume(ctx context.Context, q hostruntime.CheckpointResumeDisposalExecution) (hostruntime.CheckpointResumeDisposalResult, error) {
	r, err := f.disposalHelperFake.DisposeCheckpointResume(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateResumeRetirement struct {
	*retirementHelperFake
	late *lateCommit
}

func (f *lateResumeRetirement) RetireCheckpointResume(ctx context.Context, q hostruntime.CheckpointResumeRetirementExecution) (hostruntime.CheckpointResumeRetirementResult, error) {
	r, err := f.retirementHelperFake.RetireCheckpointResume(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionAmbiguous struct {
	*transitionAmbiguousHelperFake
	late *lateCommit
}

func (f *lateTransitionAmbiguous) ExecuteTransitionAmbiguous(ctx context.Context, q hostruntime.TransitionAmbiguousExecution) (hostruntime.TransitionAmbiguousResult, error) {
	r, err := f.transitionAmbiguousHelperFake.ExecuteTransitionAmbiguous(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionAmbiguousDisposal struct {
	*transitionAmbiguousDisposalHelperFake
	late *lateCommit
}

func (f *lateTransitionAmbiguousDisposal) DisposeTransitionAmbiguousCopy(ctx context.Context, q hostruntime.TransitionAmbiguousDisposalExecution) (hostruntime.TransitionAmbiguousDisposalResult, error) {
	r, err := f.transitionAmbiguousDisposalHelperFake.DisposeTransitionAmbiguousCopy(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionDisposal struct {
	*transitionDisposalHelperFake
	late *lateCommit
}

func (f *lateTransitionDisposal) DisposeTransitionCopy(ctx context.Context, q hostruntime.TransitionDisposalExecution) (hostruntime.TransitionDisposalResult, error) {
	r, err := f.transitionDisposalHelperFake.DisposeTransitionCopy(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionPredecessorDisposal struct {
	*transitionPredecessorDisposalHelperFake
	late *lateCommit
}

func (f *lateTransitionPredecessorDisposal) DisposeTransitionPredecessorCopy(ctx context.Context, q hostruntime.TransitionPredecessorDisposalExecution) (hostruntime.TransitionPredecessorDisposalResult, error) {
	r, err := f.transitionPredecessorDisposalHelperFake.DisposeTransitionPredecessorCopy(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionTerminal struct {
	*transitionTerminalHelperFake
	late *lateCommit
}

func (f *lateTransitionTerminal) ExecuteTransitionTerminal(ctx context.Context, q hostruntime.TransitionTerminalExecution) (hostruntime.TransitionTerminalResult, error) {
	r, err := f.transitionTerminalHelperFake.ExecuteTransitionTerminal(ctx, q)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateTransitionCollect struct {
	*transitionCollectHelperFake
	late *lateCommit
}

func (f *lateTransitionCollect) CollectTransitionCheckpoint(ctx context.Context, c hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, error) {
	r, err := f.transitionCollectHelperFake.CollectTransitionCheckpoint(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.result = &r
	f.late.finish(r)
	return r, err
}

type lateTransitionCleanup struct {
	*transitionCleanupHelperFake
	late *lateCommit
}

func (f *lateTransitionCleanup) CleanupTransitionCheckpoint(ctx context.Context, c hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, error) {
	r, err := f.transitionCleanupHelperFake.CleanupTransitionCheckpoint(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.result = &r
	f.late.finish(r)
	return r, err
}

type lateColdDisposal struct {
	*coldDisposerFake
	late *lateCommit
}

func (f *lateColdDisposal) DisposeCheckpointCold(ctx context.Context, c hostruntime.CheckpointColdDisposalCommand) (hostruntime.CheckpointColdDisposalResult, error) {
	r, err := f.coldDisposerFake.DisposeCheckpointCold(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateColdLaunchRecovery struct {
	*coldLaunchRecovererFake
	late *lateCommit
}

func (f *lateColdLaunchRecovery) RecoverCheckpointColdLaunch(ctx context.Context, c hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.CheckpointColdLaunchRecoveryResult, error) {
	r, err := f.coldLaunchRecovererFake.RecoverCheckpointColdLaunch(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateColdContainedRecovery struct {
	*coldContainedRecovererFake
	late *lateCommit
}

func (f *lateColdContainedRecovery) RecoverCheckpointColdContained(ctx context.Context, c hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.CheckpointColdContainedRecoveryResult, error) {
	r, err := f.coldContainedRecovererFake.RecoverCheckpointColdContained(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

type lateAbort struct {
	*prelaunchHelperFake
	late *lateCommit
}

func (f *lateAbort) AbortCheckpoint(ctx context.Context, c hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, error) {
	r, err := f.prelaunchHelperFake.AbortCheckpoint(ctx, c)
	r.CompletedAt = f.late.stamp(r.CompletedAt)
	f.late.finish(r)
	return r, err
}

// lateWindow returns the grant window. Builders call it immediately before
// signing so fixture hashing cannot consume the window.
type lateWindow func() (issued, expires time.Time)

type lateCommitRoute struct {
	handler *runtimeHandler
	path    string
	body    any
	// lookupPath/lookupBody, when set, read the committed receipt back through
	// the exact lookup route without another execution.
	lookupPath string
	lookupBody any
}

func lateGrant(t *testing.T, signer *executiongrant.Signer, scope, hash, node, generation, operation string, issued, expires time.Time) executiongrant.Grant {
	t.Helper()
	g, err := signer.SignCheckpoint(scope, hash, node, generation, operation, issued, expires)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func lateColdFixture() (hostruntime.CheckpointAbortCommand, hostruntime.CheckpointColdRecoveryCommand) {
	_, a := helperPrelaunchFixture()
	abort := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
	cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: strings.Repeat("4", 64)}, IssuedAt: abort.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
	return a, cold
}

func noQualification(t *testing.T) func(context.Context) (hostruntime.GenerationObservation, error) {
	return func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Error("cleanup required fresh launch qualification")
		return hostruntime.GenerationObservation{}, hostruntime.ErrInvalid
	}
}

var lateCommitCases = []struct {
	name  string
	build func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute
}{
	{"ordinary-resume-cleanup", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := ordinaryCleanupHelperCommand()
		now := time.Now().UTC()
		p := ordinaryCleanupHelperPreparation(hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)})
		x := hostruntime.OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
		resume := c.Disposal.Command.Recovery.Command.Resume
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.OrdinaryResumeCleanupScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateOrdinaryCleanup{&ordinaryCleanupHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{h, "ordinary-resume-cleanup", ordinaryResumeCleanupExecuteRequest{x, g}, "ordinary-resume-cleanup-lookup", ordinaryResumeCleanupLookupRequest{c}}
	}},
	{"ordinary-resume-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := ordinaryDisposalHelperCommand()
		now := time.Now().UTC()
		p := ordinaryDisposalHelperPreparation(hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)})
		x := hostruntime.OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
		resume := c.Recovery.Command.Resume
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.OrdinaryResumeDisposalScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateOrdinaryDisposal{&ordinaryDisposalHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{h, "ordinary-resume-disposal", ordinaryResumeDisposalExecuteRequest{x, g}, "ordinary-resume-disposal-lookup", ordinaryResumeDisposalLookupRequest{c}}
	}},
	{"ordinary-resume-recovery", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := ordinaryHelperCommand()
		now := time.Now().UTC()
		p := ordinaryHelperPreparation(hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)})
		x := hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.OrdinaryResumeRecoveryScope, x.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateOrdinaryRecovery{&ordinaryHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{h, "ordinary-resume-recovery", ordinaryResumeRecoveryExecuteRequest{x, g}, "ordinary-resume-recovery-lookup", ordinaryResumeRecoveryLookupRequest{c}}
	}},
	{"ordinary-resume-recovery-repair", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := ordinaryRepairHelperCommand()
		now := time.Now().UTC()
		p := ordinaryRepairHelperPreparation(hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}})
		x := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: c, Preparation: p}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.OrdinaryResumeRecoveryRepairScope, x.SHA256(), c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, issued, expires)
		h := &runtimeHandler{manager: &lateOrdinaryRepair{&ordinaryRepairHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{h, "ordinary-resume-recovery-repair", ordinaryResumeRecoveryRepairExecuteRequest{x, g}, "ordinary-resume-recovery-repair-lookup", ordinaryResumeRecoveryRepairLookupRequest{c}}
	}},
	{"resume-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := disposalHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.CheckpointResumeDisposalExecution{Command: c, Preparation: p}
		resume := c.Retirement.Command.Resume
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointResumeDisposalScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateResumeDisposal{&disposalHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "resume-disposal", body: checkpointResumeDisposalExecuteRequest{x, g}}
	}},
	{"resume-retirement", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := retirementHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.CheckpointResumeRetirementExecution{Command: c, Preparation: p}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointResumeRetirementScope, x.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateResumeRetirement{&retirementHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "resume-retirement", body: checkpointResumeRetirementExecuteRequest{x, g}}
	}},
	{"transition-ambiguous", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitionAmbiguousHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.TransitionAmbiguousExecution{Command: c, Preparation: p}
		resume := c.Execution.Request.Command
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionAmbiguousScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionAmbiguous{&transitionAmbiguousHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "transition-ambiguous", body: checkpointTransitionAmbiguousExecuteRequest{x, g}}
	}},
	{"transition-ambiguous-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitionAmbiguousDisposalHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.TransitionAmbiguousDisposalExecution{Command: c, Preparation: p}
		resume := c.Retirement.Command.Execution.Request.Command
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionAmbiguousDisposalScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionAmbiguousDisposal{&transitionAmbiguousDisposalHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "transition-ambiguous-disposal", body: checkpointTransitionAmbiguousDisposalExecuteRequest{x, g}}
	}},
	{"transition-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitionDisposalHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.TransitionDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.TransitionDisposalExecution{Command: c, Preparation: p}
		resume := c.Retirement.Command.Resume
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionDisposalScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionDisposal{&transitionDisposalHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "transition-disposal", body: checkpointTransitionDisposalExecuteRequest{x, g}}
	}},
	{"transition-predecessor-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitionPredecessorDisposalHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.TransitionPredecessorDisposalExecution{Command: c, Preparation: p}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionPredecessorDisposalScope, x.SHA256(), c.Transition.Manifest.Source.NodeID, c.Transition.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionPredecessorDisposal{&transitionPredecessorDisposalHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Transition.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "transition-predecessor-disposal", body: checkpointTransitionPredecessorDisposalExecuteRequest{x, g}}
	}},
	{"transition-terminal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitionTerminalHelperCommand()
		now := time.Now().UTC()
		q := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
		p := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), PreparedAt: now, ExpiresAt: q.ExpiresAt}
		x := hostruntime.TransitionTerminalExecution{Command: c, Preparation: p}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionTerminalScope, x.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionTerminal{&transitionTerminalHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		return lateCommitRoute{handler: h, path: "transition-terminal", body: checkpointTransitionTerminalExecuteRequest{x, g}}
	}},
	{"transition-collect", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c, _ := transitiontest.Collect()
		issued, expires := window()
		x := hostruntime.TransitionCollectExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: issued, ExpiresAt: expires}
		resume := c.Resume.Command
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionCollectScope, x.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionCollect{&transitionCollectHelperFake{}, late}, trust: RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: resume.Identity.NodeGenerationSHA256}
		return lateCommitRoute{h, "transition-collect", TransitionCollectRequest{x, g}, "transition-collect-lookup", c}
	}},
	{"transition-cleanup", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		c := transitiontest.Cleanup()
		issued, expires := window()
		x := hostruntime.TransitionCleanupExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: issued, ExpiresAt: expires}
		g := lateGrant(t, signer, executiongrant.CheckpointTransitionCleanupScope, x.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateTransitionCleanup{&transitionCleanupHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: c.NodeGenerationSHA256}
		return lateCommitRoute{h, "transition-cleanup", TransitionCleanupRequest{x, g}, "transition-cleanup-lookup", c}
	}},
	{"cold-disposal", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		a, cold := lateColdFixture()
		c := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointColdDisposalScope, c.SHA256(), a.Resume.Manifest.Source.NodeID, cold.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateColdDisposal{&coldDisposerFake{}, late}, trust: RuntimeTrust{NodeID: a.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: noQualification(t)}
		return lateCommitRoute{handler: h, path: "cold-disposal", body: checkpointColdDisposalRequest{c, g}}
	}},
	{"cold-launch-recovery", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		a, cold := lateColdFixture()
		c := hostruntime.CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt, TargetDataLossAcknowledged: true}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointColdLaunchRecoveryScope, c.SHA256(), a.Resume.Manifest.Source.NodeID, cold.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateColdLaunchRecovery{&coldLaunchRecovererFake{}, late}, trust: RuntimeTrust{NodeID: a.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: noQualification(t)}
		return lateCommitRoute{handler: h, path: "cold-launch-recovery", body: checkpointColdLaunchRecoveryRequest{c, g}}
	}},
	{"cold-contained-recovery", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		a, cold := lateColdFixture()
		c := hostruntime.CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt, TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointColdContainedRecoveryScope, c.SHA256(), a.Resume.Manifest.Source.NodeID, cold.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateColdContainedRecovery{&coldContainedRecovererFake{}, late}, trust: RuntimeTrust{NodeID: a.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: noQualification(t)}
		return lateCommitRoute{handler: h, path: "cold-contained-recovery", body: checkpointColdContainedRecoveryRequest{c, g}}
	}},
	{"abort", func(t *testing.T, signer *executiongrant.Signer, late *lateCommit, window lateWindow) lateCommitRoute {
		_, c := helperPrelaunchFixture()
		issued, expires := window()
		g := lateGrant(t, signer, executiongrant.CheckpointAbortScope, c.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
		h := &runtimeHandler{manager: &lateAbort{&prelaunchHelperFake{}, late}, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: noQualification(t)}
		return lateCommitRoute{handler: h, path: "abort", body: checkpointAbortRequest{c, g}}
	}},
}

func serveLateCommit(t *testing.T, h *runtimeHandler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", checkpointPrefix+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestHelperReturnsCommittedReceiptAfterGrantDeadline covers every helper
// mutation handler that previously re-verified its grant against the response
// instant. A receipt committed inside the window is returned unchanged even when
// the deadline passes before the response; a receipt stamped outside the window
// is refused; an already expired grant never reaches the executor.
func TestHelperReturnsCommittedReceiptAfterGrantDeadline(t *testing.T) {
	var lifetime time.Duration
	open := func(late *lateCommit) lateWindow {
		return func() (time.Time, time.Time) {
			issued := time.Now().UTC()
			late.mu.Lock()
			late.expires = issued.Add(lifetime)
			if !late.override.IsZero() {
				late.override = late.expires
			}
			late.mu.Unlock()
			return issued, issued.Add(lifetime)
		}
	}
	for _, tc := range lateCommitCases {
		t.Run(tc.name, func(t *testing.T) {
			// Calibrate the window to this handler's own validation cost (large
			// fixtures hash slowly under -race) so the grant is live at start.
			{
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				probe := &lateCommit{calibrate: true}
				started := time.Now()
				route := tc.build(t, signer, probe, func() (time.Time, time.Time) {
					now := time.Now().UTC()
					return now, now.Add(30 * time.Second)
				})
				if rec := serveLateCommit(t, route.handler, route.path, route.body); rec.Code != 200 {
					t.Fatalf("calibration: %d %s", rec.Code, rec.Body.String())
				}
				lifetime = 3*time.Since(started) + 500*time.Millisecond
				if lifetime > executiongrant.CheckpointMaxLifetime-time.Second {
					lifetime = executiongrant.CheckpointMaxLifetime - time.Second
				}
			}
			t.Run("deadline_passes_after_receipt", func(t *testing.T) {
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				late := &lateCommit{}
				route := tc.build(t, signer, late, open(late))
				rec := serveLateCommit(t, route.handler, route.path, route.body)
				if !time.Now().After(late.expires) {
					t.Fatal("fixture returned before grant expiry")
				}
				if rec.Code != 200 || late.executions != 1 {
					t.Fatalf("committed receipt converted to failure: %d %s executions=%d", rec.Code, rec.Body.String(), late.executions)
				}
				if !bytes.Equal(bytes.TrimSpace(rec.Body.Bytes()), late.committed) {
					t.Fatalf("response differs from committed receipt:\n%s\n%s", rec.Body.Bytes(), late.committed)
				}
				if route.lookupPath == "" {
					return
				}
				lookup := serveLateCommit(t, route.handler, route.lookupPath, route.lookupBody)
				var found struct {
					Found  bool            `json:"found"`
					Result json.RawMessage `json:"result"`
				}
				if lookup.Code != 200 || json.Unmarshal(lookup.Body.Bytes(), &found) != nil || !found.Found {
					t.Fatalf("lookup after late commit: %d %s", lookup.Code, lookup.Body.String())
				}
				var compact bytes.Buffer
				if json.Compact(&compact, found.Result) != nil || !bytes.Equal(compact.Bytes(), late.committed) || late.executions != 1 {
					t.Fatalf("lookup differs or re-executed: executions=%d\n%s\n%s", late.executions, compact.Bytes(), late.committed)
				}
			})
			t.Run("completion_outside_window", func(t *testing.T) {
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				// override is replaced by the exact grant expiry when signed.
				late := &lateCommit{override: time.Unix(1, 0)}
				route := tc.build(t, signer, late, open(late))
				rec := serveLateCommit(t, route.handler, route.path, route.body)
				if rec.Code == 200 || late.executions != 1 {
					t.Fatalf("receipt completed at grant expiry accepted: %d executions=%d", rec.Code, late.executions)
				}
			})
			t.Run("deadline_passed_before_start", func(t *testing.T) {
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				late := &lateCommit{}
				expired := func() (time.Time, time.Time) {
					now := time.Now().UTC()
					return now.Add(-20 * time.Second), now.Add(-time.Millisecond)
				}
				route := tc.build(t, signer, late, expired)
				rec := serveLateCommit(t, route.handler, route.path, route.body)
				if rec.Code == 200 || late.executions != 0 {
					t.Fatalf("expired grant reached executor: %d executions=%d", rec.Code, late.executions)
				}
			})
		})
	}
}
