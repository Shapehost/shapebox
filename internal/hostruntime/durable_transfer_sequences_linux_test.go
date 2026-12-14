//go:build linux

package hostruntime

// Ownership-transfer sequences driven by the M5-05 journal fault matrices.
// Each builder returns a fresh fixture whose attempt runs the real
// preparation and executor exactly as a control-plane retry would, with the
// recovery-generation logic the executors require (ordinary disposal repairs
// carry the next generation and the prior execution digest).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

type hjFixture struct {
	roots   []string
	exclude []string
	// payload directories: every node below them at the start is memory or
	// disk payload that may disappear only once an intent below is durable.
	payload []string
	intents []string
	// attempt runs one preparation and execution; first is false on retries.
	attempt func(first bool) (string, error)
	// lookup reports the durable result after a success.
	lookup func() (string, bool, error)
	// refused reports whether a failed replay failed closed as designed.
	refused func(error) bool
	// starts counts runtime launches (launch sequences only).
	starts *int
	rec    *hjRecorder
	extra  []string // violations found inside the attempt (launch checks)
	// state, when set, judges one on-disk state (a power-loss image or the
	// tree a dead child left) through list, which returns a directory's
	// names (nil when absent); it returns a violation or "".
	state func(list func(dir string) []string) string
}

type hjSequence struct {
	name  string
	build func(t *testing.T) *hjFixture
}

func hjRefusedRecovery(err error) bool { return errors.Is(err, ErrRecoveryRequired) }

func hjTerminalAudit(f *PersistentFleet, c TransitionTerminalCommand) func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
	return func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
		path := filepath.Join(f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, "terminal-test-executor")
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return transitionNeverExecutorEvidence{}, err
		}
		return transitionNeverExecutorEvidence{Path: path, Object: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}}, nil
	}
}

func hjTransitionTerminal(t *testing.T, repair bool) *hjFixture {
	var f *PersistentFleet
	var c TransitionTerminalCommand
	public := ""
	if repair {
		f, c, public = transitionRepairFixture(t)
	} else {
		f, c = transitionNeverFixture(t)
	}
	return hjTerminalFrom(f, c, public, repair)
}
func hjTerminalFrom(f *PersistentFleet, c TransitionTerminalCommand, public string, repair bool) *hjFixture {
	if repair {
		// An explicit repair is accepted only once the original launch grant
		// has expired (verifyTransitionRepairAuthority).
		if d := time.Until(c.RepairAuthorization.Grant.Payload.ExpiresAt); d > 0 {
			time.Sleep(d + 10*time.Millisecond)
		}
	}
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	ctx := context.Background()
	compat := func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)},
		attempt: func(bool) (string, error) {
			now := time.Now().UTC()
			q := TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			var p TransitionTerminalPreparation
			var err error
			if repair {
				p, err = f.prepareTransitionNeverTerminalAuthority(ctx, q, hjTerminalAudit(f, c), compat, public)
			} else {
				p, err = f.prepareTransitionNeverTerminal(ctx, q, hjTerminalAudit(f, c), compat)
			}
			if err != nil {
				return "", err
			}
			r, err := f.executeTransitionNeverTerminal(ctx, TransitionTerminalExecution{Command: c, Preparation: p}, nil)
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid terminal result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupTransitionTerminal(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

func hjTransitionDisposal(t *testing.T) *hjFixture {
	f, c := transitionDisposalFixture(t)
	return hjTransitionDisposalFrom(f, c)
}
func hjTransitionDisposalFrom(f *PersistentFleet, c TransitionDisposalCommand) *hjFixture {
	m := f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Retirement.Command.Resume.Identity.OperationID
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", id)},
		intents: []string{filepath.Join(m.p.Workspace, "checkpoint-transition-disposals", id+".json")},
		attempt: func(bool) (string, error) {
			now := time.Now().UTC()
			p, err := f.PrepareTransitionDisposal(ctx, TransitionDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
			if err != nil {
				return "", err
			}
			r, err := f.DisposeTransitionCopy(ctx, TransitionDisposalExecution{Command: c, Preparation: p})
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid disposal result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupTransitionDisposal(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

func hjResumeRetirement(t *testing.T) *hjFixture {
	f, c := claimedRetirementFleetFixture(t)
	return hjResumeRetirementFrom(f, c)
}
func hjResumeRetirementFrom(f *PersistentFleet, c CheckpointResumeRetirementCommand) *hjFixture {
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)},
		attempt: func(bool) (string, error) {
			now := time.Now().UTC()
			q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
			p, err := f.prepareCheckpointResumeRetirement(ctx, q, func(CheckpointResumeRetirementPolicy) bool { return true }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			})
			if err != nil {
				return "", err
			}
			r, err := f.RetireCheckpointResume(ctx, CheckpointResumeRetirementExecution{Command: c, Preparation: p})
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid retirement result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupCheckpointResumeRetirement(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjRetainedReleased requires that a successful attempt leaves no retained
// source session (it is dropped before the first durable write).
func hjRetainedReleased(fx *hjFixture, m *PersistentManager) *hjFixture {
	attempt := fx.attempt
	fx.attempt = func(first bool) (string, error) {
		r, err := attempt(first)
		if err == nil && m.session != nil {
			fx.extra = append(fx.extra, "attempt succeeded with the retained source session still held")
		}
		return r, err
	}
	return fx
}

func hjResumeDisposal(t *testing.T) *hjFixture {
	f, c := resumeDisposalFleetFixture(t, false)
	return hjResumeDisposalFrom(f, c)
}
func hjResumeDisposalFrom(f *PersistentFleet, c CheckpointResumeDisposalCommand) *hjFixture {
	m := f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Retirement.Command.Resume.Identity.OperationID
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "checkpoint-resume-quarantine", id)},
		intents: []string{filepath.Join(m.p.Workspace, "checkpoint-resume-disposals", id+".json")},
		attempt: func(bool) (string, error) {
			now := time.Now().UTC()
			p, err := f.PrepareCheckpointResumeDisposal(ctx, CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)})
			if err != nil {
				return "", err
			}
			r, err := f.DisposeCheckpointResume(ctx, CheckpointResumeDisposalExecution{Command: c, Preparation: p})
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid disposal result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupCheckpointResumeDisposal(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjOrdinaryDisposalAttempt is the control plane's retry rule: a recorded
// execution is only continued by an explicit repair of the next generation
// bound to the last execution digest.
func hjOrdinaryDisposalAttempt(ctx context.Context, f *PersistentFleet, c OrdinaryResumeDisposalCommand, first bool) (string, error) {
	var progress OrdinaryResumeDisposalProgress
	if !first {
		var err error
		if progress, err = f.InspectOrdinaryResumeDisposal(ctx, c); err != nil {
			return "", fmt.Errorf("inspect: %w", err)
		}
	}
	now := time.Now().UTC()
	q := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if progress.ExecutionPresent {
		generation := progress.RepairGeneration + 1
		q.Repair = OrdinaryResumeDisposalRepair{Generation: generation, OperationID: fmt.Sprintf("%030x%02x", 0x9, generation), PriorExecutionSHA256: progress.LastExecutionSHA256}
	}
	p, err := f.PrepareOrdinaryResumeDisposal(ctx, q)
	if err != nil {
		return "", err
	}
	e := OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
	r, err := f.ExecuteOrdinaryResumeDisposal(ctx, e)
	if err == nil && (!e.AcceptsResult(r) || !r.ValidFor(c)) {
		err = errors.New("invalid ordinary disposal result")
	}
	return r.SHA256(), err
}

func hjOrdinaryDisposal(t *testing.T) *hjFixture {
	f, c := ordinaryDisposalDiskFixture(t)
	return hjOrdinaryDisposalFrom(f, c)
}
func hjOrdinaryDisposalFrom(f *PersistentFleet, c OrdinaryResumeDisposalCommand) *hjFixture {
	m := f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Recovery.Command.Resume.Identity.OperationID
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", id)},
		intents: []string{filepath.Join(m.p.Workspace, "ordinary-resume-disposals", id+".json")},
		attempt: func(first bool) (string, error) { return hjOrdinaryDisposalAttempt(ctx, f, c, first) },
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeDisposal(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjOrdinaryRecoveryFrom drives ordinary resume recovery. A retry after an
// interrupted execution whose intent is durable must be an explicit repair
// (sequence 1, bound to the prior execution digest); otherwise it is a fresh
// execution.
func hjOrdinaryRecoveryFrom(f *PersistentFleet, c OrdinaryResumeRecoveryCommand, public string) *hjFixture {
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	ctx := context.Background()
	var prior *OrdinaryResumeRecoveryExecution
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)},
		attempt: func(bool) (string, error) {
			now := time.Now().UTC()
			request := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			if prior != nil {
				g, err := readCheckpointAccountingProjection(ctx, m.p)
				if err != nil {
					return "", err
				}
				if _, recorded := g.ordinaryExecutions[c.Resume.Identity.OperationID]; recorded {
					repair := OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: 1, RepairID: strings.Repeat("8", 32), Command: c, PriorExecutionSHA256: prior.SHA256(), IssuedAt: c.NotBefore, NotBefore: c.NotBefore.Add(OrdinaryResumeRecoveryGrantDrain)}
					prep, err := f.PrepareOrdinaryResumeRecoveryRepair(ctx, OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: repair, Request: request}, public)
					if err != nil {
						return "", err
					}
					e := OrdinaryResumeRecoveryRepairExecution{Repair: repair, Preparation: prep}
					r, err := f.ExecuteOrdinaryResumeRecoveryRepair(ctx, e)
					if err == nil && !e.AcceptsResult(r) {
						err = errors.New("invalid ordinary recovery repair result")
					}
					return r.Recovery.SHA256(), err
				}
			}
			p, err := f.PrepareOrdinaryResumeRecovery(ctx, request, public)
			if err != nil {
				return "", err
			}
			e := OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
			prior = &e
			r, err := f.ExecuteOrdinaryResumeRecovery(ctx, e)
			if err == nil && !e.AcceptsResult(r) {
				err = errors.New("invalid ordinary recovery result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeRecovery(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjOrdinaryCleanupFrom drives the ordinary cleanup family (#437): a
// recorded execution is continued only by an explicit repair of the next
// generation bound to the last execution digest.
func hjOrdinaryCleanupFrom(f *PersistentFleet, c OrdinaryResumeCleanupCommand) *hjFixture {
	m := f.managers[c.DiskOwnerOperationID]
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", c.DiskOwnerOperationID)},
		intents: []string{filepath.Join(m.p.Workspace, ordinaryCleanupJournalDirectory, c.OperationID+".plan.json")},
		attempt: func(first bool) (string, error) {
			now := time.Now().UTC()
			q := OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			var progress OrdinaryResumeCleanupProgress
			if !first {
				var err error
				if progress, err = f.InspectOrdinaryResumeCleanup(ctx, c); err != nil {
					return "", fmt.Errorf("inspect: %w", err)
				}
			}
			if progress.ExecutionPresent {
				generation := progress.RepairGeneration + 1
				q.Repair = OrdinaryResumeCleanupRepair{Generation: generation, OperationID: fmt.Sprintf("%030x%02x", 0x2f, generation), PriorExecutionSHA256: progress.LastExecutionSHA256}
			}
			p, err := f.PrepareOrdinaryResumeCleanup(ctx, q)
			if err != nil {
				return "", fmt.Errorf("prepare: %w", err)
			}
			e := OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
			r, err := f.ExecuteOrdinaryResumeCleanup(ctx, e)
			if err == nil && (!e.AcceptsResult(r) || !r.ValidFor(c)) {
				err = errors.New("invalid ordinary cleanup result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeCleanup(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

func hjRebootRetirement(t *testing.T) *hjFixture {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	return hjRebootFrom(rebootCrashFixture(t))
}
func hjRebootFrom(in rebootCrashInput) *hjFixture {
	observe := func(context.Context) (GenerationObservation, error) { return in.Observation, nil }
	digest := func(r RebootRetirementResult) string { raw, _ := json.Marshal(r); return string(raw) }
	return &hjFixture{
		roots: []string{in.Policy.StateDirectory},
		attempt: func(bool) (string, error) {
			r, err := RetireRegisteredRoot(context.Background(), in.Policy, in.Execution, observe)
			if err == nil && !r.ValidFor(in.Execution.Command, in.Execution.Graph) {
				err = errors.New("invalid reboot retirement result")
			}
			return digest(r), err
		},
		lookup: func() (string, bool, error) {
			r, err := RetireRegisteredRoot(context.Background(), in.Policy, in.Execution, observe)
			return digest(r), err == nil, err
		},
		refused: hjRefusedRecovery,
	}
}

// hjTransitionLaunch drives the transition launch core: execution record,
// checkpoint claim, resume intent, runtime start, running record and resumed
// receipt. The test backend stands in for the VMM; it publishes the prepared
// and launched ownership records through the real ownership writer.
func hjTransitionLaunch(t *testing.T) *hjFixture { return hjTransitionLaunchWith(t, false) }

// hjTransitionLaunchWith with retain launches in the helper that suspended the
// source: the manager still holds the exit-proven source session.
func hjTransitionLaunchWith(t *testing.T, retain bool) *hjFixture {
	m, old, _ := transitionExecutionOnDiskFixture(t, true)
	c := old.Command
	ownership := filepath.Join(m.p.Workspace, "persistent-ownership")
	preparedName, launchedName := c.Identity.OperationID+".prepared.json", c.Identity.OperationID+".launched.json"
	preparedRaw, err := os.ReadFile(filepath.Join(ownership, preparedName))
	if err != nil {
		t.Fatal(err)
	}
	launchedRaw, err := os.ReadFile(filepath.Join(ownership, launchedName))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{preparedName, launchedName} {
		if err = os.Remove(filepath.Join(ownership, name)); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(c.PriorOwnership)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	for _, suffix := range []string{".transition-resume-intent.json", ".transition-resumed.json", ".transition-execution.json"} {
		if err := os.Remove(filepath.Join(dir, c.Identity.OperationID+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	pins, err := pinTransitionPayload(context.Background(), m.p.Workspace, c.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pins.Close() })
	now := time.Now().UTC()
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	prep := TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), SourceProvenanceSHA256: c.Evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: c.Evidence.Target.ProvenanceSHA256, CurrentRootSHA256: c.Evidence.Target.Root.hash(), CurrentLaneSHA256: c.Evidence.Target.Qualification.hash(), PayloadInventorySHA256: pins.InventorySHA256(), PreparedAt: now, ExpiresAt: q.ExpiresAt}
	e := TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	verify := func(claimed bool) error {
		if !authorization.ValidAt(signer.PublicKey(), time.Now().UTC()) {
			return ErrRecoveryRequired
		}
		return transitionLaunchSourceFence(context.Background(), m.p, c, claimed)
	}
	starts := 0
	fx := &hjFixture{
		roots:   []string{m.p.Workspace},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		starts:  &starts,
		refused: func(err error) bool { return err != nil },
	}
	publish := func(name string, raw []byte) error {
		w, d, err := ownershipDir(m.p.Workspace, true)
		if err != nil {
			return err
		}
		defer w.Close()
		defer d.Close()
		return ownershipWrite(d, name, json.RawMessage(raw))
	}
	start := func(ctx context.Context, p Profile, command TransitionResumeCommand, payload *transitionPayloadPins, guard func(context.Context) error) (persistentBackend, error) {
		// A runtime may start only once its execution record, the checkpoint
		// claim (checkpoint store, #439) and the resume intent are durable.
		if fx.rec != nil {
			fx.extra = append(fx.extra, fx.rec.requireDurable("launch", filepath.Join(dir, c.Identity.OperationID+".transition-execution.json"), filepath.Join(dir, c.Identity.OperationID+".transition-resume-intent.json"))...)
		}
		if m.session != nil {
			fx.extra = append(fx.extra, "launch: a session coexists with the transition claim")
		}
		if err := publish(preparedName, preparedRaw); err != nil {
			return nil, fmt.Errorf("prepared record: %w", err)
		}
		if err := guard(ctx); err != nil {
			return nil, fmt.Errorf("launch guard: %w", err)
		}
		if err := publish(launchedName, launchedRaw); err != nil {
			return nil, fmt.Errorf("launched record: %w", err)
		}
		starts++
		return &transitionLaunchTestBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, evidence: old.Status.Evidence, runtime: old.Runtime}, nil
	}
	if retain {
		retainSuspendedSource(t, m, c.Manifest)
	}
	fx.attempt = func(bool) (string, error) {
		// The launch publishes its exclusive execution record first; an
		// existing record (any retry) refuses, as in the fleet launcher.
		if err := writeExclusive(dir, c.Identity.OperationID+".transition-execution.json", authorization); err != nil {
			return "", fmt.Errorf("execution record: %w", err)
		}
		r, err := m.executeTransitionResumeLocked(context.Background(), authorization, pins, verify, start)
		if err != nil {
			err = fmt.Errorf("launch core (starts=%d): %w", starts, err)
		}
		if err == nil && !r.ValidForExecution(e) {
			err = errors.New("invalid launch result")
		}
		return r.SHA256(), err
	}
	fx.lookup = func() (string, bool, error) {
		g, err := readCheckpointAccountingProjection(context.Background(), m.p)
		r, found := g.transitionResumed[c.Identity.OperationID]
		return r.SHA256(), found, err
	}
	return fx
}

// hjTransitionAmbiguousFrom drives the ambiguous-launch quarantine executor
// (#453 follow-up: D5 had no row here). The executor only renames the
// launch's runtime tree into checkpoint-transition-ambiguous-quarantine, so
// no payload file may ever be missing and there is no deletion intent; its
// receipt and ownership commit must not outlive the rename.
func hjTransitionAmbiguous(t *testing.T) *hjFixture {
	f, c, public := transitionAmbiguousFixture(t)
	return hjTransitionAmbiguousFrom(f, c, public)
}
func hjTransitionAmbiguousFrom(f *PersistentFleet, c TransitionAmbiguousCommand, public string) *hjFixture {
	m := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
	ctx := context.Background()
	return &hjFixture{
		roots:   []string{m.p.Workspace, f.dir},
		exclude: []string{filepath.Join(m.p.Workspace, "checkpoint-artifacts")},
		payload: []string{filepath.Join(m.p.Workspace, "persistent-disks", c.Execution.Request.Command.Identity.OperationID)},
		attempt: func(bool) (string, error) {
			e, err := prepareTransitionAmbiguousWith(f, c, public)
			if err != nil {
				return "", err
			}
			r, err := f.ExecuteTransitionAmbiguous(ctx, e)
			if err == nil && !r.ValidFor(c) {
				err = errors.New("invalid ambiguous result")
			}
			return r.SHA256(), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := f.LookupTransitionAmbiguous(ctx, c)
			return r.SHA256(), found, err
		},
		refused: hjRefusedRecovery,
	}
}

var hjSequences = []hjSequence{
	{"transition-launch", hjTransitionLaunch},
	{"transition-never", func(t *testing.T) *hjFixture { return hjTransitionTerminal(t, false) }},
	{"transition-repair", func(t *testing.T) *hjFixture { return hjTransitionTerminal(t, true) }},
	{"transition-disposal", hjTransitionDisposal},
	{"resume-retirement", hjResumeRetirement},
	// The same sequences in the helper that suspended the source (M5 W3c F.4):
	// the manager still holds the exit-proven source session.
	{"resume-retirement-retained", func(t *testing.T) *hjFixture {
		f, c := claimedRetirementFleetFixture(t)
		retainSuspendedSource(t, f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID], c.Resume.Manifest)
		return hjRetainedReleased(hjResumeRetirementFrom(f, c), f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID])
	}},
	{"transition-never-retained", func(t *testing.T) *hjFixture {
		f, c := transitionNeverFixture(t)
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		retainSuspendedSource(t, m, c.Resume.Manifest)
		return hjRetainedReleased(hjTerminalFrom(f, c, "", false), m)
	}},
	{"transition-launch-retained", func(t *testing.T) *hjFixture { return hjTransitionLaunchWith(t, true) }},
	// A launch that stopped after its execution record but before the launch
	// core's release and claim: the repair-authorized never-launched terminal
	// settles it while the manager still holds the retained source session.
	{"transition-repair-retained", func(t *testing.T) *hjFixture {
		f, c, public := transitionRepairFixture(t)
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		retainSuspendedSource(t, m, c.Resume.Manifest)
		return hjRetainedReleased(hjTerminalFrom(f, c, public, true), m)
	}},
	{"resume-disposal", hjResumeDisposal},
	{"ordinary-recovery", func(t *testing.T) *hjFixture {
		f, c, public := ordinaryRecoveryDiskFixture(t)
		return hjOrdinaryRecoveryFrom(f, c, public)
	}},
	{"ordinary-disposal", hjOrdinaryDisposal},
	{"ordinary-cleanup", func(t *testing.T) *hjFixture {
		f, c := ordinaryCleanupDiskFixture(t)
		return hjOrdinaryCleanupFrom(f, c)
	}},
	{"reboot-retirement", hjRebootRetirement},
	{"transition-collect", hjTransitionCollect},
	{"transition-cleanup", hjTransitionCleanup},
	{"transition-ambiguous", hjTransitionAmbiguous},
	{"reboot-collection-v2", hjRebootCollectionV2},
	// CKP-06 D1: the DeletedOwner variant of the version 2 collection.
	{"reboot-collection-deleted", hjRebootCollectionDeleted},
	// CKP-06 D2: a deleted owner holding guest file and exec retention records.
	{"reboot-collection-deleted-families", hjRebootCollectionDeletedFamilies},
	// CKP-102 CD2: storage-only collection after a completed D1 integrity abort and delete.
	{"reboot-collection-checkpoint-deleted", hjRebootCollectionCheckpointDeleted},
	{"chain2-collect-1", hjTwoLink("collect-1")},
	{"chain2-collect-2", hjTwoLink("collect-2")},
	{"chain2-cleanup", hjTwoLink("cleanup")},
	{"chain2-cleanup-direct", hjTwoLink("cleanup-direct")},
	{"qualification-prune", func(t *testing.T) *hjFixture { fx, _ := hjQualificationPrune(t); return fx }},
	{"qualification-history-prune", func(t *testing.T) *hjFixture { fx, _ := hjQualificationHistoryPrune(t); return fx }},
	{"tenant-network-prune", func(t *testing.T) *hjFixture { fx, _ := hjTenantNetworkPrune(t); return fx }},
	{"fleet-route-retire", func(t *testing.T) *hjFixture { fx, _ := hjFleetRouteRetire(t); return fx }},
	// SEC-90 slice 4: the guest exec retirement (sec90_slice4_hj_linux_test.go).
	{"exec-retirement", hjExecRetirement},
	// LNX-01: every durable step of a create, then restart recovery
	// (persistent_create_interrupt_linux_test.go).
	{"create-isolated", hjCreate(false)},
	{"create-restricted", hjCreate(true)},
}
