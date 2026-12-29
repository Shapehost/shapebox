package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"strings"
)

// checkpointProjection is accounting/recovery metadata, never artifact readiness.
// A missing completion retains compute and the maximum reserved disk charge.
type checkpointProjection struct {
	ordinaryExecutions            map[string]OrdinaryResumeRecoveryExecution
	ordinaryRepairExecutions      map[string]OrdinaryResumeRecoveryRepairExecution
	ordinaryDisposed              map[string]OrdinaryResumeDisposalResult
	ordinaryTerminalIntents       map[string]OrdinaryResumeRecoveryCommand
	ordinaryTerminals             map[string]OrdinaryResumeRecoveryResult
	transitionPredecessorDisposed map[string]TransitionPredecessorDisposalResult
	transitionAmbiguousDisposed   map[string]TransitionAmbiguousDisposalResult
	transitionAuthorizations      map[string]TransitionExecutionAuthorization
	transitionAmbiguousIntents    map[string]TransitionAmbiguousCommand
	transitionAmbiguousResults    map[string]TransitionAmbiguousResult
	transitionDisposed            map[string]TransitionDisposalResult
	transitionResumes             map[string]TransitionResumeCommand
	transitionResumed             map[string]TransitionResumeResult
	transitionTerminals           map[string]TransitionTerminalCommand
	transitionTerminated          map[string]TransitionTerminalResult
	resumeDisposed                map[string]CheckpointResumeDisposalResult
	resumeRetirements             map[string]CheckpointResumeRetirementCommand
	resumeRetired                 map[string]CheckpointResumeRetirementResult
	coldContainedRecoveries       map[string]CheckpointColdContainedRecoveryCommand
	coldContainedRecovered        map[string]CheckpointColdContainedRecoveryResult
	coldLaunchRecoveries          map[string]CheckpointColdLaunchRecoveryCommand
	coldLaunchRecovered           map[string]CheckpointColdLaunchRecoveryResult
	coldDisposals                 map[string]CheckpointColdDisposalCommand
	coldDisposed                  map[string]CheckpointColdDisposalResult
	coldClaims                    map[string]CheckpointColdRecoveryCommand
	coldCompleted                 map[string]CheckpointColdRecoveryResult
	aborts                        map[string]CheckpointAbortCommand
	aborted                       map[string]CheckpointAbortResult
	recovered                     map[string]checkpointRecoveredExit
	stopped                       map[string]PersistentStatus
	stops                         map[string]checkpointStopIntent
	present                       bool
	active                        bool
	diskMiB                       int64
	suspends                      map[string]SuspendCommand
	suspended                     map[string]SuspendResult
	resumes                       map[string]ResumeCommand
	resumed                       map[string]ResumeResult
	exited                        map[string]checkpoint.ExitProof
	owners                        map[string]checkpoint.Ownership
	transitionOwners              map[string]checkpoint.TransitionOwnership
	// damaged is the suspend operation whose capture's metadata a damage
	// probe admission could not read (CKP-117); only
	// readCheckpointDamageProjection sets it.
	damaged string
	// CKP-10 S2 fences are keyed by resume operation. Each fence closes
	// the owner to legacy mutation (readCheckpointProjectionBound) and resume claims.
	damageFenced       map[string]CheckpointDamageFenceResult
	damageClaim        *damageRecoveryClaim
	damageSourceActive bool // compute held independently of the claimed successor

	// suspendAborts and suspendAborted are the CKP-105 S3 abort records of
	// a suspend that failed after its intent, keyed by the suspend
	// operation. A suspend with an abort receipt is settled: the projection
	// moves it from suspends to settledSuspends, where it holds nothing.
	suspendAborts   map[string]SuspendAbortCommand
	suspendAborted  map[string]SuspendAbortResult
	settledSuspends map[string]SuspendCommand

	// suspendDisposals and suspendFailed are the CKP-105 S5b R4 residue
	// disposal records, keyed by the suspend operation. A suspend with a
	// disposal receipt (.suspend-failed.json) is settled as failed: it moves
	// to settledSuspends too, and its owner is a dead owner.
	suspendDisposals map[string]SuspendResidueDisposalCommand
	suspendFailed    map[string]SuspendResidueDisposalResult
	// settledNames counts the journal names of every settled suspend.
	settledNames int
}

// historicalOwner is only for validating already-recorded predecessor journals.
// Mutation consumers must use owners or explicitly support transitionOwners.
func (g checkpointProjection) historicalOwner(id string) checkpoint.Ownership {
	if o, ok := g.transitionOwners[id]; ok {
		return o.PriorOwnership
	}
	return g.owners[id]
}

func readCheckpointProjection(ctx context.Context, p Profile) (checkpointProjection, error) {
	return readCheckpointProjectionBound(ctx, p.Workspace, profileHash(p), p.RuntimeShape())
}

// readCheckpointProjectionIn is readCheckpointProjection from the journal j
// holds: a writer reads the projection through the descriptor it then
// writes below (SEC-90 slice 3).
func readCheckpointProjectionIn(ctx context.Context, j *checkpointJournal, p Profile) (checkpointProjection, error) {
	g, err := readCheckpointAccountingProjectionIn(ctx, j, p.Workspace, profileHash(p), p.RuntimeShape(), nil, fullCheckpointHistory)
	return legacyCheckpointProjection(g, err)
}

// Legacy mutation/recovery consumers remain closed until they explicitly support v3.
// Ordinary consumers of a settled successor use readCheckpointSuccessorProjection.
func readCheckpointProjectionBound(ctx context.Context, workspace, profile string, shape runtimeprofile.Shape) (checkpointProjection, error) {
	return legacyCheckpointProjection(readCheckpointAccountingProjectionBound(ctx, workspace, profile, shape))
}

// legacyCheckpointProjection closes a projection that holds transition
// records to the legacy consumers.
func legacyCheckpointProjection(g checkpointProjection, err error) (checkpointProjection, error) {
	if err == nil && (len(g.transitionOwners) != 0 || len(g.transitionAuthorizations) != 0 || len(g.transitionPredecessorDisposed) != 0) {
		return g, ErrRecoveryRequired
	}
	// CKP-10 S2: a damage fence closes the owner to every legacy mutation
	// and recovery (abort, cold recovery, cleanup, retirement, ordinary
	// recovery) until a slice that knows the fence (S3, S4, S5) admits it.
	if err == nil && len(g.damageFenced) != 0 {
		return g, ErrRecoveryRequired
	}
	return g, err
}

func readCheckpointAccountingProjection(ctx context.Context, p Profile) (checkpointProjection, error) {
	return readCheckpointAccountingProjectionBound(ctx, p.Workspace, profileHash(p), p.RuntimeShape())
}

// readCheckpointAccountingProjectionJ is readCheckpointAccountingProjection
// from the journal j holds (SEC-90 slice 3).
func readCheckpointAccountingProjectionJ(ctx context.Context, j *checkpointJournal, p Profile) (checkpointProjection, error) {
	return readCheckpointAccountingProjectionIn(ctx, j, p.Workspace, profileHash(p), p.RuntimeShape(), nil, fullCheckpointHistory)
}

func readCheckpointAccountingProjectionBound(ctx context.Context, workspace, profile string, shape runtimeprofile.Shape) (checkpointProjection, error) {
	return readCheckpointAccountingProjectionWith(ctx, workspace, profile, shape, nil)
}

// checkpointDamageTolerance names the one published capture a damage probe
// admission (CKP-117) may project without its publication metadata: the
// suspend operation, its checkpoint and its manifest pin.
type checkpointDamageTolerance struct{ suspendID, checkpointID, pin string }

// readCheckpointDamageProjection is readCheckpointProjection for the damage
// probe admission only (CKP-117, docs/design/checkpoint-damaged-recovery.md
// §2.1). It differs in one place: when the ownership metadata of exactly the
// probed capture cannot be read (a missing, unreadable or substituted
// manifest, a manifest that no longer matches its pin, a foreign entry, a
// damaged ownership journal), the projection records that capture as
// damaged, keeps its full hold, and goes on, provided no resume, abort or
// transition record names it. Every other record and every other capture is
// read as strictly as before. The result admits only the read-only
// diagnosis: no caller may claim, launch, retire, collect or release from it.
// Store reads run under checkpoint.ReadOnlyContext, so they do not sweep.
func readCheckpointDamageProjection(ctx context.Context, p Profile, c ResumeCommand) (checkpointProjection, error) {
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return checkpointProjection{}, err
	}
	defer j.Close()
	return readCheckpointDamageProjectionIn(ctx, j, p, c)
}

// readCheckpointDamageProjectionIn is readCheckpointDamageProjection from the
// journal j holds (SEC-90 slice 3): the damage fence reads its projection
// below the descriptor it then writes its receipt below. The read is as
// read-only as before (the store under checkpoint.ReadOnlyContext; the
// journal's own read barriers only).
func readCheckpointDamageProjectionIn(ctx context.Context, j *checkpointJournal, p Profile, c ResumeCommand) (checkpointProjection, error) {
	return readDamagePublicationIn(ctx, j, p, c.Manifest, c.ManifestSHA256)
}

func readDamagePublicationIn(ctx context.Context, j *checkpointJournal, p Profile, m checkpoint.Manifest, pin string) (checkpointProjection, error) {
	tol := &checkpointDamageTolerance{suspendID: m.Source.SuspendOperationID, checkpointID: m.CheckpointID, pin: pin}
	g, err := readCheckpointAccountingProjectionIn(checkpoint.ReadOnlyContext(ctx), j, p.Workspace, profileHash(p), p.RuntimeShape(), tol, fullCheckpointHistory)
	if err != nil {
		return g, err
	}
	return g, checkpointDamageProjectionAdmits(g, tol)
}

// checkpointDamageProjectionAdmits is the damage admission's rule over a
// projection read: any transition record of the owner refuses (a
// transition-consumed or transitioning owner is never diagnosed or fenced
// through this admission, whatever capture it names), and the probe or fence
// must name a capture this owner published at its pin and still holds.
func checkpointDamageProjectionAdmits(g checkpointProjection, tol *checkpointDamageTolerance) error {
	if tol == nil || len(g.transitionOwners) != 0 || len(g.transitionAuthorizations) != 0 || len(g.transitionPredecessorDisposed) != 0 {
		return ErrRecoveryRequired
	}
	r, ok := g.suspended[tol.suspendID]
	if !ok || r.Manifest.CheckpointID != tol.checkpointID || r.Manifest.SHA256() != tol.pin {
		return ErrRecoveryRequired
	}
	return nil
}

// damageTolerated reports whether the capture id, whose suspend receipt r is
// valid, is the one tol names and nothing has acted on it since: no resume
// (claimed or not), and no transition authorization or resume of it.
// Aborts, retirements, ordinary recoveries and cold claims all bind a resume
// record or the owner journal this projection could not read, so they stay
// refused below.
func (tol *checkpointDamageTolerance) damageTolerated(g checkpointProjection, id string, r SuspendResult) bool {
	if tol == nil || id != tol.suspendID || r.Manifest.CheckpointID != tol.checkpointID || r.Manifest.SHA256() != tol.pin {
		return false
	}
	for _, c := range g.resumes {
		if c.Manifest.Source.SuspendOperationID == id {
			return false
		}
	}
	for _, a := range g.transitionAuthorizations {
		if a.Execution.Request.Command.Manifest.Source.SuspendOperationID == id {
			return false
		}
	}
	for _, c := range g.transitionResumes {
		if c.Manifest.Source.SuspendOperationID == id {
			return false
		}
	}
	return true
}

func readCheckpointAccountingProjectionWith(ctx context.Context, workspace, profile string, shape runtimeprofile.Shape, tol *checkpointDamageTolerance) (checkpointProjection, error) {
	j, e := openCheckpointJournal(workspace)
	if e != nil {
		g, _ := readCheckpointAccountingProjectionIn(ctx, &checkpointJournal{}, workspace, profile, shape, tol, fullCheckpointHistory)
		return g, ErrRecoveryRequired
	}
	defer j.Close()
	return readCheckpointAccountingProjectionIn(ctx, j, workspace, profile, shape, tol, fullCheckpointHistory)
}

type checkpointProjectionScope uint8

const (
	fullCheckpointHistory checkpointProjectionScope = iota
	settledSuspendsOnly
)

// readCheckpointAccountingProjectionIn reads the projection from the
// journal j holds (SEC-90 slice 3). The full projection also consults
// families under workspace by path. The settled-only drain instead requires
// those families absent below j.root and never reopens the workspace.
func readCheckpointAccountingProjectionIn(ctx context.Context, j *checkpointJournal, workspace, profile string, shape runtimeprofile.Shape, tol *checkpointDamageTolerance, scope checkpointProjectionScope) (checkpointProjection, error) {
	g := checkpointProjection{ordinaryDisposed: map[string]OrdinaryResumeDisposalResult{}, ordinaryExecutions: map[string]OrdinaryResumeRecoveryExecution{}, ordinaryRepairExecutions: map[string]OrdinaryResumeRecoveryRepairExecution{}, ordinaryTerminalIntents: map[string]OrdinaryResumeRecoveryCommand{}, ordinaryTerminals: map[string]OrdinaryResumeRecoveryResult{}, transitionPredecessorDisposed: map[string]TransitionPredecessorDisposalResult{}, transitionAmbiguousDisposed: map[string]TransitionAmbiguousDisposalResult{}, transitionAuthorizations: map[string]TransitionExecutionAuthorization{}, transitionAmbiguousIntents: map[string]TransitionAmbiguousCommand{}, transitionAmbiguousResults: map[string]TransitionAmbiguousResult{}, transitionDisposed: map[string]TransitionDisposalResult{}, transitionResumes: map[string]TransitionResumeCommand{}, transitionResumed: map[string]TransitionResumeResult{}, transitionTerminals: map[string]TransitionTerminalCommand{}, transitionTerminated: map[string]TransitionTerminalResult{}, transitionOwners: map[string]checkpoint.TransitionOwnership{}, resumeDisposed: map[string]CheckpointResumeDisposalResult{}, resumeRetirements: map[string]CheckpointResumeRetirementCommand{}, resumeRetired: map[string]CheckpointResumeRetirementResult{}, coldContainedRecoveries: map[string]CheckpointColdContainedRecoveryCommand{}, coldContainedRecovered: map[string]CheckpointColdContainedRecoveryResult{}, coldLaunchRecoveries: map[string]CheckpointColdLaunchRecoveryCommand{}, coldLaunchRecovered: map[string]CheckpointColdLaunchRecoveryResult{}, coldDisposals: map[string]CheckpointColdDisposalCommand{}, coldDisposed: map[string]CheckpointColdDisposalResult{}, coldClaims: map[string]CheckpointColdRecoveryCommand{}, coldCompleted: map[string]CheckpointColdRecoveryResult{}, aborts: map[string]CheckpointAbortCommand{}, aborted: map[string]CheckpointAbortResult{}, damageFenced: map[string]CheckpointDamageFenceResult{}, recovered: map[string]checkpointRecoveredExit{}, stopped: map[string]PersistentStatus{}, stops: map[string]checkpointStopIntent{}, suspends: map[string]SuspendCommand{}, suspended: map[string]SuspendResult{}, suspendAborts: map[string]SuspendAbortCommand{}, suspendAborted: map[string]SuspendAbortResult{}, settledSuspends: map[string]SuspendCommand{}, suspendDisposals: map[string]SuspendResidueDisposalCommand{}, suspendFailed: map[string]SuspendResidueDisposalResult{}, resumes: map[string]ResumeCommand{}, resumed: map[string]ResumeResult{}, exited: map[string]checkpoint.ExitProof{}, owners: map[string]checkpoint.Ownership{}}
	// SEC-90 slice 3: the journal is listed and every record read below
	// the descriptor j holds, opened beneath the pinned workspace; a writer
	// that passes its own journal then writes below the same descriptor.
	if !j.exists() {
		return g, nil
	}
	names, e := j.names(8192)
	if e != nil || len(names) > 8192 {
		return g, ErrRecoveryRequired
	}
	g.present = len(names) > 0
	if !g.present {
		return g, nil
	}
	if scope == settledSuspendsOnly {
		// Filter the very listing used below, before any record can
		// dispatch to a verifier for a different family.
		if _, ok := settledSuspendNameSets(names); !ok {
			return g, ErrRecoveryRequired
		}
	}
	// Every record below is evidence for a replay, a lookup that reports
	// success, or a later launch or deletion. Each file's bytes are fsynced as
	// it is read; this barrier makes every name read below durable (callers
	// hold the workspace lock, so the listing cannot grow underneath it).
	if e = j.sync(); e != nil {
		return g, e
	}
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return g, e
		}
		var raw []byte
		var err error
		if strings.HasSuffix(name, ".resume-recovery.json") {
			raw, err = j.cleanupData(name)
		} else {
			raw, err = j.readFile(name, true)
		}
		if err != nil {
			return g, err
		}
		switch {
		// CKP-105 S3 abort records. An older projection knows neither
		// name and refuses the journal (fail closed on downgrade).
		case strings.HasSuffix(name, suspendAbortIntentSuffix):
			var c SuspendAbortCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Suspend().Source.SuspendOperationID+suspendAbortIntentSuffix || c.Suspend().Source.ProfileSHA256 != profile || c.Suspend().Resources != shape {
				return g, ErrRecoveryRequired
			}
			g.suspendAborts[c.Suspend().Source.SuspendOperationID] = c
		case strings.HasSuffix(name, suspendAbortReceiptSuffix):
			var r SuspendAbortResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Suspend().Source.SuspendOperationID+suspendAbortReceiptSuffix {
				return g, ErrRecoveryRequired
			}
			g.suspendAborted[r.Command.Suspend().Source.SuspendOperationID] = r
		// CKP-105 S5b disposal records; an older projection refuses them.
		case strings.HasSuffix(name, suspendDisposeIntentSuffix):
			var c SuspendResidueDisposalCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Suspend().Source.SuspendOperationID+suspendDisposeIntentSuffix || c.Suspend().Source.ProfileSHA256 != profile || c.Suspend().Resources != shape {
				return g, ErrRecoveryRequired
			}
			g.suspendDisposals[c.Suspend().Source.SuspendOperationID] = c
		case strings.HasSuffix(name, suspendFailedSuffix):
			var r SuspendResidueDisposalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Suspend().Source.SuspendOperationID+suspendFailedSuffix {
				return g, ErrRecoveryRequired
			}
			g.suspendFailed[r.Command.Suspend().Source.SuspendOperationID] = r
		case strings.HasSuffix(name, ".resume-disposed.json"):
			var result CheckpointResumeDisposalResult
			if decode(raw, &result) != nil || !result.ValidFor(result.Command) || name != result.Command.Retirement.Command.Resume.Identity.OperationID+".resume-disposed.json" {
				return g, ErrRecoveryRequired
			}
			g.resumeDisposed[result.Command.Retirement.Command.Resume.Identity.OperationID] = result
		case strings.HasSuffix(name, ".ordinary-execution-intent.json"):
			var e OrdinaryResumeRecoveryExecution
			if decode(raw, &e) != nil || !e.Valid() || name != e.Command.Resume.Identity.OperationID+".ordinary-execution-intent.json" || e.Command.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.ordinaryExecutions[e.Command.Resume.Identity.OperationID] = e
		case strings.HasSuffix(name, ".ordinary-repair-intent.json"):
			var e OrdinaryResumeRecoveryRepairExecution
			if decode(raw, &e) != nil || !e.Valid() || name != e.Repair.RepairID+".ordinary-repair-intent.json" || e.Repair.Command.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.ordinaryRepairExecutions[e.Repair.RepairID] = e
		case strings.HasSuffix(name, ".ordinary-disposed.json"):
			var r OrdinaryResumeDisposalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Recovery.Command.Resume.Identity.OperationID+".ordinary-disposed.json" {
				return g, ErrRecoveryRequired
			}
			g.ordinaryDisposed[r.Command.Recovery.Command.Resume.Identity.OperationID] = r
		case strings.HasSuffix(name, ".ordinary-terminal-intent.json"):
			var c OrdinaryResumeRecoveryCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Resume.Identity.OperationID+".ordinary-terminal-intent.json" || c.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.ordinaryTerminalIntents[c.Resume.Identity.OperationID] = c
		case strings.HasSuffix(name, ".ordinary-terminal.json"):
			var r OrdinaryResumeRecoveryResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Resume.Identity.OperationID+".ordinary-terminal.json" {
				return g, ErrRecoveryRequired
			}
			g.ordinaryTerminals[r.Command.Resume.Identity.OperationID] = r
		case strings.HasSuffix(name, ".resume-retirement-intent.json"):
			var c CheckpointResumeRetirementCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Resume.Identity.OperationID+".resume-retirement-intent.json" || c.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.resumeRetirements[c.Resume.Identity.OperationID] = c
		case strings.HasSuffix(name, ".resume-retired.json"):
			var r CheckpointResumeRetirementResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Resume.Identity.OperationID+".resume-retired.json" {
				return g, ErrRecoveryRequired
			}
			g.resumeRetired[r.Command.Resume.Identity.OperationID] = r
		case strings.HasSuffix(name, ".cold-contained-recovery-intent.json"):
			var c CheckpointColdContainedRecoveryCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Cold.Identity.OperationID+".cold-contained-recovery-intent.json" {
				return g, ErrRecoveryRequired
			}
			g.coldContainedRecoveries[c.Cold.Identity.OperationID] = c
		case strings.HasSuffix(name, ".cold-contained-recovered.json"):
			var r CheckpointColdContainedRecoveryResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Cold.Identity.OperationID+".cold-contained-recovered.json" {
				return g, ErrRecoveryRequired
			}
			g.coldContainedRecovered[r.Command.Cold.Identity.OperationID] = r
		case strings.HasSuffix(name, ".cold-launch-recovery-intent.json"):
			var c CheckpointColdLaunchRecoveryCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Cold.Identity.OperationID+".cold-launch-recovery-intent.json" {
				return g, ErrRecoveryRequired
			}
			g.coldLaunchRecoveries[c.Cold.Identity.OperationID] = c
		case strings.HasSuffix(name, ".cold-launch-recovered.json"):
			var r CheckpointColdLaunchRecoveryResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Cold.Identity.OperationID+".cold-launch-recovered.json" {
				return g, ErrRecoveryRequired
			}
			g.coldLaunchRecovered[r.Command.Cold.Identity.OperationID] = r
		case strings.HasSuffix(name, ".cold-disposal-intent.json"):
			var c CheckpointColdDisposalCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Cold.Identity.OperationID+".cold-disposal-intent.json" {
				return g, ErrRecoveryRequired
			}
			g.coldDisposals[c.Cold.Identity.OperationID] = c
		case strings.HasSuffix(name, ".cold-disposed.json"):
			var r CheckpointColdDisposalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Cold.Identity.OperationID+".cold-disposed.json" {
				return g, ErrRecoveryRequired
			}
			g.coldDisposed[r.Command.Cold.Identity.OperationID] = r
		case strings.HasSuffix(name, ".cold-claim.json"):
			var c CheckpointColdRecoveryCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Abort.Command.Resume.Identity.OperationID+".cold-claim.json" {
				return g, ErrRecoveryRequired
			}
			g.coldClaims[c.Abort.Command.Resume.Identity.OperationID] = c
		case strings.HasSuffix(name, ".cold-completed.json"):
			var r CheckpointColdRecoveryResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Abort.Command.Resume.Identity.OperationID+".cold-completed.json" {
				return g, ErrRecoveryRequired
			}
			g.coldCompleted[r.Command.Abort.Command.Resume.Identity.OperationID] = r
		// CKP-10 S2. A REV_S3 or S1 projection knows no such name and
		// refuses the journal (fail closed on downgrade).
		case strings.HasSuffix(name, damageClaimSuffix):
			var claim damageRecoveryClaim
			if g.damageClaim != nil || decode(raw, &claim) != nil || !claim.valid() || name != claim.Command.Candidate.Fence.Command.Resume().Identity.OperationID+damageClaimSuffix {
				return g, ErrRecoveryRequired
			}
			g.damageClaim = &claim
		case strings.HasSuffix(name, checkpointDamageFenceSuffix):
			var r CheckpointDamageFenceResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Resume().Identity.OperationID+checkpointDamageFenceSuffix || r.Command.Resume().ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.damageFenced[r.Command.Resume().Identity.OperationID] = r
		case strings.HasSuffix(name, ".abort-intent.json"):
			var c CheckpointAbortCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Resume.Identity.OperationID+".abort-intent.json" || c.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.aborts[c.Resume.Identity.OperationID] = c
		case strings.HasSuffix(name, ".aborted.json"):
			var r CheckpointAbortResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Resume.Identity.OperationID+".aborted.json" {
				return g, ErrRecoveryRequired
			}
			g.aborted[r.Command.Resume.Identity.OperationID] = r
		case strings.HasSuffix(name, ".suspend-intent.json"):
			var c SuspendCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Source.SuspendOperationID+".suspend-intent.json" || c.Source.ProfileSHA256 != profile || c.Resources != shape {
				return g, ErrRecoveryRequired
			}
			if scope == settledSuspendsOnly {
				if c.ColdOrigin != nil {
					return g, ErrRecoveryRequired
				}
			} else if err = checkColdOrigin(ctx, workspace, profile, c.ColdOrigin); err != nil {
				return g, err
			}
			g.suspends[c.Source.SuspendOperationID] = c
		case strings.HasSuffix(name, ".suspended.json"):
			var r SuspendResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Source.SuspendOperationID+".suspended.json" {
				return g, ErrRecoveryRequired
			}
			g.suspended[r.Command.Source.SuspendOperationID] = r
		case strings.HasSuffix(name, ".transition-predecessor-disposed.json"):
			var result TransitionPredecessorDisposalResult
			if decode(raw, &result) != nil || !result.ValidFor(result.Command) || name != result.Command.Retirement.Command.Resume.Identity.OperationID+".transition-predecessor-disposed.json" || result.Command.Transition.ProfileSHA256 != profile || result.Command.Transition.Manifest.Resources != shape {
				return g, ErrRecoveryRequired
			}
			if err := verifyTransitionPredecessorDisposalHistory(workspace, result); err != nil {
				return g, err
			}
			g.transitionPredecessorDisposed[result.Command.Retirement.Command.Resume.Identity.OperationID] = result
		case strings.HasSuffix(name, ".transition-disposed.json"):
			var r TransitionDisposalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Retirement.Command.Resume.Identity.OperationID+".transition-disposed.json" || verifyTransitionDisposalHistory(workspace, r) != nil {
				return g, ErrRecoveryRequired
			}
			g.transitionDisposed[r.Command.Retirement.Command.Resume.Identity.OperationID] = r

		case strings.HasSuffix(name, ".transition-ambiguous-disposed.json"):
			var r TransitionAmbiguousDisposalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Retirement.Command.Prepared.OperationID+".transition-ambiguous-disposed.json" {
				return g, ErrRecoveryRequired
			}
			if err := verifyTransitionAmbiguousDisposalHistory(workspace, r); err != nil {
				return g, err
			}
			g.transitionAmbiguousDisposed[r.Command.Retirement.Command.Prepared.OperationID] = r
		case strings.HasSuffix(name, ".transition-execution.json"):
			var a TransitionExecutionAuthorization
			if decode(raw, &a) != nil || a.Version != 1 || !a.Execution.Valid() {
				return g, ErrRecoveryRequired
			}
			c, p := a.Execution.Request.Command, a.Grant.Payload
			// Projection is conservative metadata, not signature authority. Every
			// executor verifies the protected journal against its configured issuer key.
			if name != c.Identity.OperationID+".transition-execution.json" || c.ProfileSHA256 != profile || c.Manifest.Resources != shape || p.Scope != executiongrant.CheckpointTransitionResumeScope || p.CommandSHA256 != a.Execution.SHA256() || p.NodeID != c.Evidence.NodeID || p.NodeGenerationSHA256 != c.Identity.NodeGenerationSHA256 || p.OperationID != c.Identity.OperationID || a.Grant.Signature == "" || !p.ExpiresAt.After(p.IssuedAt) || p.IssuedAt.Before(a.Execution.Preparation.PreparedAt) || p.ExpiresAt.After(a.Execution.Preparation.ExpiresAt) {
				return g, ErrRecoveryRequired
			}
			g.transitionAuthorizations[c.Identity.OperationID] = a
		case strings.HasSuffix(name, ".transition-ambiguous-intent.json"):
			var c TransitionAmbiguousCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Execution.Request.Command.Identity.OperationID+".transition-ambiguous-intent.json" || c.Execution.Request.Command.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.transitionAmbiguousIntents[c.Execution.Request.Command.Identity.OperationID] = c
		case strings.HasSuffix(name, ".transition-ambiguous.json"):
			var r TransitionAmbiguousResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Execution.Request.Command.Identity.OperationID+".transition-ambiguous.json" {
				return g, ErrRecoveryRequired
			}
			g.transitionAmbiguousResults[r.Command.Execution.Request.Command.Identity.OperationID] = r
		case strings.HasSuffix(name, ".transition-resume-intent.json"):
			var c TransitionResumeCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Identity.OperationID+".transition-resume-intent.json" || c.ProfileSHA256 != profile || c.Manifest.Resources != shape {
				return g, ErrRecoveryRequired
			}
			g.transitionResumes[c.Identity.OperationID] = c
		case strings.HasSuffix(name, ".transition-resumed.json"):
			var r TransitionResumeResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Identity.OperationID+".transition-resumed.json" {
				return g, ErrRecoveryRequired
			}
			g.transitionResumed[r.Command.Identity.OperationID] = r
		case strings.HasSuffix(name, ".transition-terminal-intent.json"):
			var c TransitionTerminalCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Resume.Identity.OperationID+".transition-terminal-intent.json" || c.Resume.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.transitionTerminals[c.Resume.Identity.OperationID] = c
		case strings.HasSuffix(name, ".transition-terminal.json"):
			var r TransitionTerminalResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Resume.Identity.OperationID+".transition-terminal.json" {
				return g, ErrRecoveryRequired
			}
			g.transitionTerminated[r.Command.Resume.Identity.OperationID] = r
		case strings.HasSuffix(name, ".resume-intent.json"):
			var c ResumeCommand
			if decode(raw, &c) != nil || !c.Valid() || name != c.Identity.OperationID+".resume-intent.json" || c.ProfileSHA256 != profile {
				return g, ErrRecoveryRequired
			}
			g.resumes[c.Identity.OperationID] = c
		case strings.HasSuffix(name, ".resumed.json"):
			var r ResumeResult
			if decode(raw, &r) != nil || !r.ValidFor(r.Command) || name != r.Command.Identity.OperationID+".resumed.json" {
				return g, ErrRecoveryRequired
			}
			g.resumed[r.Command.Identity.OperationID] = r
		case strings.HasSuffix(name, ".checkpoint-stop-intent.json"):
			id := strings.TrimSuffix(name, ".checkpoint-stop-intent.json")
			var r checkpointStopIntent
			if decode(raw, &r) != nil || r.Version != 1 || !operationPattern.MatchString(r.StopOperationID) || r.Runtime.OperationID != id {
				return g, ErrRecoveryRequired
			}
			g.stops[id] = r
		case strings.HasSuffix(name, ".checkpoint-stopped.json"):
			id := strings.TrimSuffix(name, ".checkpoint-stopped.json")
			var r PersistentStatus
			if decode(raw, &r) != nil || r.OperationID != id || !r.ValidObservation() || r.State != "stopped" || r.Shutdown == nil {
				return g, ErrRecoveryRequired
			}
			g.stopped[id] = r
		case strings.HasSuffix(name, ".resume-recovery.json"):
			id := strings.TrimSuffix(name, ".resume-recovery.json")
			var r checkpointRecoveredExit
			if decode(raw, &r) != nil || r.Cleanup.StartOperationID != id {
				return g, ErrRecoveryRequired
			}
			g.recovered[id] = r
		case strings.HasSuffix(name, ".resume-exited.json"):
			id := strings.TrimSuffix(name, ".resume-exited.json")
			var r checkpoint.ExitProof
			if !operationPattern.MatchString(id) || decode(raw, &r) != nil || r.Runtime.OperationID != id || !digestPattern.MatchString(r.ReceiptSHA256) || !checkpointTime(r.ExitedAt) {
				return g, ErrRecoveryRequired
			}
			g.exited[id] = r
		default:
			return g, ErrRecoveryRequired
		}
	}
	// CKP-105 S3: an abort binds exactly its retained suspend intent, which
	// has no receipt; its receipt binds the abort. A settled suspend holds no
	// capture budget, no compute and no checkpoint ID: it leaves suspends,
	// and neither its operation nor its checkpoint may be reused.
	for id, c := range g.suspendAborts {
		intent, ok := g.suspends[id]
		if !ok || intent.SHA256() != c.Suspend().SHA256() {
			return g, ErrRecoveryRequired
		}
		if _, done := g.suspended[id]; done {
			return g, ErrRecoveryRequired
		}
	}
	// CKP-105 S5b: a disposal binds exactly its retained suspend intent,
	// which has no receipt and no abort receipt (an abort intent without its
	// receipt may lie beside it: a helper crash during the abort is R4); its
	// receipt binds the disposal.
	for id, c := range g.suspendDisposals {
		intent, ok := g.suspends[id]
		if !ok || intent.SHA256() != c.Suspend().SHA256() {
			return g, ErrRecoveryRequired
		}
		if _, done := g.suspended[id]; done {
			return g, ErrRecoveryRequired
		}
		if _, done := g.suspendAborted[id]; done {
			return g, ErrRecoveryRequired
		}
	}
	for id, r := range g.suspendAborted {
		c, ok := g.suspendAborts[id]
		if !ok || !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
		g.settledSuspends[id] = g.suspends[id]
		delete(g.suspends, id)
		g.settledNames += 3
	}
	for id, r := range g.suspendFailed {
		c, ok := g.suspendDisposals[id]
		if !ok || !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
		g.settledSuspends[id] = g.suspends[id]
		delete(g.suspends, id)
		g.settledNames += 3
		if _, ok := g.suspendAborts[id]; ok {
			g.settledNames++
		}
	}
	settledCheckpoints := map[string]bool{}
	for id, settled := range g.settledSuspends {
		if settledCheckpoints[settled.CheckpointID] {
			return g, ErrRecoveryRequired
		}
		settledCheckpoints[settled.CheckpointID] = true
		for _, c := range g.suspends {
			if c.CheckpointID == settled.CheckpointID {
				return g, ErrRecoveryRequired
			}
		}
		if _, ok := g.resumes[id]; ok {
			return g, ErrRecoveryRequired
		}
	}
	// A journal of settled suspends alone is no checkpoint history (the
	// lifecycle fence's settledSuspendJournalKinds).
	// CKP-10 S2: a fence binds exactly a published capture at its pin and a
	// resume that never claimed, aborted or cold-recovered it.
	for id, r := range g.damageFenced {
		c := r.Command.Resume()
		s, ok := g.suspended[c.Manifest.Source.SuspendOperationID]
		if !ok || s.Manifest.SHA256() != c.ManifestSHA256 {
			return g, ErrRecoveryRequired
		}
		_, resumed := g.resumes[id]
		_, aborting := g.aborts[id]
		_, aborted := g.aborted[id]
		_, cold := g.coldClaims[id]
		if resumed || aborting || aborted || cold {
			return g, ErrRecoveryRequired
		}
		for _, other := range g.resumes {
			if other.Manifest.Source.SuspendOperationID == c.Manifest.Source.SuspendOperationID {
				return g, ErrRecoveryRequired
			}
		}
	}
	if claim := g.damageClaim; claim != nil {
		candidate := claim.Command.Candidate
		resume := candidate.Fence.Command.Resume()
		fence, ok := g.damageFenced[resume.Identity.OperationID]
		if !ok || len(g.damageFenced) != 1 || fence.SHA256() != candidate.FenceSHA256 {
			return g, ErrRecoveryRequired
		}
	}
	g.present = len(names) != g.settledNames
	if scope == settledSuspendsOnly {
		if g.present || len(g.settledSuspends) == 0 {
			return g, ErrRecoveryRequired
		}
		for _, name := range settledSuspendForeignFamilies {
			if _, err := lstatJournalAt(j.root, name); !os.IsNotExist(err) {
				return g, ErrRecoveryRequired
			}
		}
		return g, nil
	}
	sourceSeen := map[string]bool{}
	for id, c := range g.suspends {
		if sourceSeen[c.Source.StartOperationID] {
			return g, ErrRecoveryRequired
		}
		sourceSeen[c.Source.StartOperationID] = true
		g.diskMiB += 2 * (c.Resources.MemoryMiB + c.Resources.DiskMiB + 64)
		r, complete := g.suspended[id]
		if !complete {
			g.active = true
			continue
		}
		if !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
		store, err := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
		if err != nil {
			return g, err
		}
		_, owner, err := store.ReadOwnershipMetadata(ctx, r.Manifest.CheckpointID, r.Manifest.SHA256())
		if err != nil {
			// This is a separately validated schema, not a normalized legacy
			// owner. Invalid legacy metadata cannot pass the v3 reader.
			_, transition, transitionErr := store.ReadTransitionOwnershipMetadata(ctx, r.Manifest.CheckpointID, r.Manifest.SHA256())
			if transitionErr != nil {
				store.Close()
				if ctx.Err() == nil && tol.damageTolerated(g, id, r) {
					// CKP-117: the probed capture's metadata does not read.
					// Hold everything it could hold and record no owner, so
					// every check below that needs one refuses.
					g.damaged = id
					g.active = true
					g.diskMiB += c.Resources.MemoryMiB + c.Resources.DiskMiB + 64
					continue
				}
				return g, errors.Join(ErrRecoveryRequired, err, transitionErr)
			}
			g.transitionOwners[id] = transition
			owner = transition.PriorOwnership
			// Store hashes do not prove privileged exit/disposal completion.
			// Preserve a complete target copy until the host terminal protocol
			// verifies those receipts. Typed activity (compute) is resolved only
			// at the end of this projection: by the protected collection reader,
			// a terminal copy disposal, or the exact successor suspend edge.
			disposed, complete := g.transitionDisposed[transition.Resume.OperationID]
			neverGone := complete && transition.UnlaunchedRetirement != nil && disposed.Command.Retirement.StoreRetirement() == *transition.UnlaunchedRetirement
			ambiguous, complete := g.transitionAmbiguousDisposed[transition.Resume.OperationID]
			ambiguousGone := complete && transition.AmbiguousRetirement != nil && ambiguous.Command.Retirement.StoreRetirement() == *transition.AmbiguousRetirement
			if !neverGone && !ambiguousGone {
				g.diskMiB += c.Resources.MemoryMiB + c.Resources.DiskMiB + 64
			}
		} else {
			// A relinquished source also has no resume claim. Never project
			// it as an ordinary suspended capture or grant cleanup authority.
			if owner.Relinquishment != nil {
				store.Close()
				return g, ErrRecoveryRequired
			}
			g.owners[id] = owner
		}
		store.Close()
		if owner.SourceExit == nil || *owner.SourceExit != r.SourceExit {
			return g, ErrRecoveryRequired
		}
		for _, retired := range owner.RetiredAttempts {
			result, ok := g.resumeRetired[retired.Resume.OperationID]
			if !ok || result.StoreRetirement() != retired {
				return g, ErrRecoveryRequired
			}
			// Preserve the entire reserved target-copy budget even when the
			// interrupted clone is sparse or smaller than that maximum.
			legacy, old := g.resumeDisposed[retired.Resume.OperationID]
			typed, current := g.transitionPredecessorDisposed[retired.Resume.OperationID]
			if old && current {
				return g, ErrRecoveryRequired
			}
			if !old && !current {
				g.diskMiB += c.Resources.MemoryMiB + c.Resources.DiskMiB + 64
			} else if old && legacy.Command.Retirement.StoreRetirement() != retired || current && typed.Command.Retirement.StoreRetirement() != retired {
				return g, ErrRecoveryRequired
			}
		}
		if owner.Resume != nil {
			g.diskMiB += c.Resources.MemoryMiB + c.Resources.DiskMiB + 64
			resume, exists := g.resumes[owner.Resume.OperationID]
			if !exists {
				g.active = true
				continue
			}
			if resume.ResumeIdentity() != *owner.Resume || resume.ManifestSHA256 != r.Manifest.SHA256() {
				return g, ErrRecoveryRequired
			}
			if owner.ResumeExit == nil {
				g.active = true
			} else if exit, ok := g.exited[owner.Resume.OperationID]; !ok || exit != *owner.ResumeExit {
				recovery, exists := g.recovered[owner.Resume.OperationID]
				if ok || !exists || recovery.Exit != *owner.ResumeExit {
					return g, ErrRecoveryRequired
				}
				// Durable recovery proof exists, but final publication still needs
				// signed cleanup repair. Keep compute/storage held meanwhile.
				g.active = true
			}
		}
	}
	// A new transition identity cannot alias any predecessor command, including
	// administrative retirement/disposal operations not embedded in v2 ownership.
	transitionIDs := map[string]bool{}
	for _, o := range g.transitionOwners {
		for _, id := range []string{o.Resume.OperationID, o.Transition.TransitionID} {
			if transitionIDs[id] {
				return g, ErrRecoveryRequired
			}
			transitionIDs[id] = true
		}
	}
	for _, c := range g.suspends {
		if transitionIDs[c.Source.SuspendOperationID] || transitionIDs[c.Source.DiskOwnerOperationID] {
			return g, ErrRecoveryRequired
		}
		if transitionIDs[c.Source.StartOperationID] && !transitionSuccessorJournalMatches(g, c) {
			return g, ErrRecoveryRequired
		}
	}
	for id := range g.resumes {
		if transitionIDs[id] {
			return g, ErrRecoveryRequired
		}
	}
	for _, c := range g.resumeRetirements {
		if transitionIDs[c.OperationID] {
			return g, ErrRecoveryRequired
		}
	}
	for _, r := range g.resumeDisposed {
		if transitionIDs[r.Command.OperationID] {
			return g, ErrRecoveryRequired
		}
	}
	for id, r := range g.suspended {
		c, ok := g.suspends[id]
		if !ok || !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.resumes {
		r, ok := g.suspended[c.Manifest.Source.SuspendOperationID]
		if !ok || r.Manifest.SHA256() != c.ManifestSHA256 {
			return g, ErrRecoveryRequired
		}
		o := g.historicalOwner(c.Manifest.Source.SuspendOperationID)
		if o.Resume == nil || *o.Resume != c.ResumeIdentity() {
			historical := false
			for _, prior := range o.RetiredAttempts {
				if prior.Resume == c.ResumeIdentity() {
					historical = true
				}
			}
			if !historical {
				return g, ErrRecoveryRequired
			}
			if _, ok := g.resumed[id]; ok {
				return g, ErrRecoveryRequired
			}
			if _, ok := g.exited[id]; ok {
				return g, ErrRecoveryRequired
			}
		}
		if r, ok := g.resumed[id]; ok && !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
	}
	for id, e := range g.ordinaryExecutions {
		resume, ok := g.resumes[id]
		if !ok || resume.SHA256() != e.Command.Resume.SHA256() {
			return g, ErrRecoveryRequired
		}
		g.active = true
	}
	for _, e := range g.ordinaryRepairExecutions {
		resume, ok := g.resumes[e.Repair.Command.Resume.Identity.OperationID]
		if !ok || resume.SHA256() != e.Repair.Command.Resume.SHA256() {
			return g, ErrRecoveryRequired
		}
		g.active = true
	}
	for id, c := range g.ordinaryTerminalIntents {
		resume, ok := g.resumes[id]
		if !ok || resume.SHA256() != c.Resume.SHA256() || checkpoint.OwnershipSHA256(g.historicalOwner(c.Resume.Manifest.Source.SuspendOperationID)) != checkpoint.OwnershipSHA256(c.ExpectedOwnership) {
			return g, ErrRecoveryRequired
		}
		if _, ok := g.resumed[id]; ok {
			return g, ErrRecoveryRequired
		}
		if _, ok := g.exited[id]; ok {
			return g, ErrRecoveryRequired
		}
		if _, ok := g.resumeRetirements[id]; ok {
			return g, ErrRecoveryRequired
		}
		if _, ok := g.aborts[id]; ok {
			return g, ErrRecoveryRequired
		}
		if r, ok := g.ordinaryTerminals[id]; ok && !r.ValidFor(c) {
			return g, ErrRecoveryRequired
		}
		// Terminal drain is not disposal or ownership release. Keep every hold.
		g.active = true
	}
	for id := range g.ordinaryTerminals {
		if _, ok := g.ordinaryTerminalIntents[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, r := range g.ordinaryDisposed {
		terminal, ok := g.ordinaryTerminals[id]
		if !ok || terminal.SHA256() != r.Command.Recovery.SHA256() {
			return g, ErrRecoveryRequired
		}
		if err := verifyOrdinaryDisposalHistory(workspace, r); err != nil {
			return g, err
		}
		if g.diskMiB < r.ReleasedCopyDiskMiB {
			return g, ErrRecoveryRequired
		}
		g.diskMiB -= r.ReleasedCopyDiskMiB
		// Compute and every predecessor/source/checkpoint hold stay conservative.
		g.active = true
	}
	for id, c := range g.resumeRetirements {
		resume, ok := g.resumes[id]
		if !ok || resume.SHA256() != c.Resume.SHA256() {
			return g, ErrRecoveryRequired
		}
		owner := g.historicalOwner(c.Resume.Manifest.Source.SuspendOperationID)
		if r, ok := g.resumeRetired[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
			historical := false
			for _, prior := range owner.RetiredAttempts {
				if prior == r.StoreRetirement() {
					historical = true
				}
			}
			if !historical {
				// Receipt publication precedes ownership replacement. Keep the
				// full hold while exact signed replay repairs that transition.
				if owner.Resume == nil || *owner.Resume != c.Resume.ResumeIdentity() {
					return g, ErrRecoveryRequired
				}
				g.active = true
			}
		} else {
			g.active = true
		}
	}
	for id := range g.resumeRetired {
		if _, ok := g.resumeRetirements[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, disposed := range g.resumeDisposed {
		retired, ok := g.resumeRetired[id]
		if !ok || disposed.Command.Retirement.SHA256() != retired.SHA256() {
			return g, ErrRecoveryRequired
		}
		found := false
		for _, prior := range g.historicalOwner(retired.Command.Resume.Manifest.Source.SuspendOperationID).RetiredAttempts {
			if prior == retired.StoreRetirement() {
				found = true
			}
		}
		if !found {
			return g, ErrRecoveryRequired
		}
		if err := verifyResumeDisposalHistory(workspace, disposed); err != nil {
			return g, err
		}
	}
	for _, result := range g.transitionPredecessorDisposed {
		if !transitionPredecessorDisposalLocalAuthority(g, result.Command) || transitionIDs[result.Command.OperationID] {
			return g, ErrRecoveryRequired
		}
	}
	for id, r := range g.recovered {
		result, ok := g.resumed[id]
		if !ok || !r.validFor(result) || !checkpointCleanupAuthorityMatches(r.Cleanup, profile, g) {
			return g, ErrRecoveryRequired
		}
		if exit, ok := g.exited[id]; ok && exit != r.Exit {
			return g, ErrRecoveryRequired
		}
	}
	for id := range g.resumed {
		if _, ok := g.resumes[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id := range g.exited {
		if _, ok := g.resumes[id]; !ok {
			if _, typed := g.transitionResumes[id]; !typed {
				return g, ErrRecoveryRequired
			}
		}
	}
	for id, intent := range g.stops {
		if r, typed := g.transitionResumed[id]; typed {
			if intent.Runtime != r.Runtime || intent.StopOperationID == id {
				return g, ErrRecoveryRequired
			}
			continue
		}
		r, ok := g.resumed[id]
		if !ok || intent.Runtime != r.Runtime || intent.StopOperationID == id {
			return g, ErrRecoveryRequired
		}
	}
	for id, status := range g.stopped {
		if r, typed := g.transitionResumed[id]; typed {
			proof, exited := g.exited[id]
			intent, hasIntent := g.stops[id]
			if !exited || !hasIntent || !transitionStoppedMatches(status, r) || intent.StopOperationID != status.Shutdown.StopOperationID || !status.StoppedAt.Equal(proof.ExitedAt) {
				return g, ErrRecoveryRequired
			}
			continue
		}
		r, ok := g.resumed[id]
		proof, exited := g.exited[id]
		intent, hasIntent := g.stops[id]
		if !ok || !exited || !hasIntent || !checkpointStoppedMatches(status, r) || intent.StopOperationID != status.Shutdown.StopOperationID || !status.StoppedAt.Equal(proof.ExitedAt) {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.aborts {
		s, ok := g.suspended[c.Resume.Manifest.Source.SuspendOperationID]
		o := g.owners[c.Resume.Manifest.Source.SuspendOperationID]
		if !ok || s.Manifest.SHA256() != c.Resume.ManifestSHA256 || o.Resume != nil || o.SourceExit == nil || *o.SourceExit != c.Refusal.SourceExit {
			return g, ErrRecoveryRequired
		}
		if _, ok := g.resumes[id]; ok {
			return g, ErrRecoveryRequired
		}
		if r, ok := g.aborted[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
		} else {
			g.active = true
		}
	}
	for id := range g.aborted {
		if _, ok := g.aborts[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.coldClaims {
		a, ok := g.aborted[id]
		if !ok || snapshotHash(a) != snapshotHash(c.Abort) {
			return g, ErrRecoveryRequired
		}
		if recovered, ok := g.coldContainedRecovered[c.Identity.OperationID]; ok {
			if recovered.Command.Cold.SHA256() != c.SHA256() {
				return g, ErrRecoveryRequired
			}
		} else if recovered, ok := g.coldLaunchRecovered[c.Identity.OperationID]; ok {
			if recovered.Command.Cold.SHA256() != c.SHA256() {
				return g, ErrRecoveryRequired
			}
		} else if disposed, ok := g.coldDisposed[c.Identity.OperationID]; ok {
			if disposed.Command.Cold.SHA256() != c.SHA256() {
				return g, ErrRecoveryRequired
			}
		} else if r, ok := g.coldCompleted[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
		} else {
			g.active = true
			g.diskMiB += c.Abort.Command.Resume.Manifest.Resources.DiskBudgetMiB()
		}
	}
	for id := range g.coldCompleted {
		if _, ok := g.coldClaims[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.coldDisposals {
		a, ok := g.aborted[c.Cold.Abort.Command.Resume.Identity.OperationID]
		if !ok || snapshotHash(a) != snapshotHash(c.Cold.Abort) || len(g.coldCompleted) != 0 {
			return g, ErrRecoveryRequired
		}
		if claim, ok := g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID]; ok && claim.SHA256() != c.Cold.SHA256() {
			return g, ErrRecoveryRequired
		}
		if r, ok := g.coldDisposed[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
		} else {
			g.active = true
		}
	}
	for id := range g.coldDisposed {
		if _, ok := g.coldDisposals[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.coldLaunchRecoveries {
		if len(g.coldCompleted) != 0 || len(g.coldDisposals) != 0 || g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID].SHA256() != c.Cold.SHA256() {
			return g, ErrRecoveryRequired
		}
		if r, ok := g.coldLaunchRecovered[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
		} else {
			g.active = true
		}
	}
	for id := range g.coldLaunchRecovered {
		if _, ok := g.coldLaunchRecoveries[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	for id, c := range g.coldContainedRecoveries {
		if len(g.coldCompleted) != 0 || len(g.coldDisposals) != 0 || len(g.coldLaunchRecoveries) != 0 || g.coldClaims[c.Cold.Abort.Command.Resume.Identity.OperationID].SHA256() != c.Cold.SHA256() {
			return g, ErrRecoveryRequired
		}
		if r, ok := g.coldContainedRecovered[id]; ok {
			if !r.ValidFor(c) {
				return g, ErrRecoveryRequired
			}
		} else {
			g.active = true
		}
	}
	for id := range g.coldContainedRecovered {
		if _, ok := g.coldContainedRecoveries[id]; !ok {
			return g, ErrRecoveryRequired
		}
	}
	if e := validateTransitionProjection(g); e != nil {
		return g, e
	}
	if e := verifyCheckpointNetworkHistory(ctx, workspace, g); e != nil {
		return g, e
	}
	released, err := checkpointCollectedDisk(ctx, workspace, profile, g)
	if err != nil || released > g.diskMiB {
		return g, ErrRecoveryRequired
	}
	typedReleased, collected, err := transitionCollectedDisk(ctx, workspace, profile, g)
	if err != nil || released+typedReleased > g.diskMiB {
		return g, ErrRecoveryRequired
	}
	g.diskMiB -= released + typedReleased
	// An unresolved damage target cannot offset an earlier over-release.
	if claim := g.damageClaim; claim != nil {
		g.damageSourceActive, g.active = g.active, true
		g.diskMiB += claim.Command.Candidate.Fence.Command.Resume().Manifest.Resources.DiskBudgetMiB()
	}
	for _, owner := range g.transitionOwners {
		disposed, done := g.transitionDisposed[owner.Resume.OperationID]
		terminalCopyGone := done && owner.UnlaunchedRetirement != nil && disposed.Command.Retirement.StoreRetirement() == *owner.UnlaunchedRetirement
		ambiguous, done := g.transitionAmbiguousDisposed[owner.Resume.OperationID]
		terminalCopyGone = terminalCopyGone || (done && owner.AmbiguousRetirement != nil && ambiguous.Command.Retirement.StoreRetirement() == *owner.AmbiguousRetirement)
		// A runtime that exited into its exact successor capture holds no
		// compute, as an ordinary owner's exact resume exit does not (and as the
		// control plane releases compute when that successor suspend completes).
		// Its old capture and target copy stay in diskMiB until collection.
		if !collected[owner.CheckpointID] && !terminalCopyGone && !transitionSuccessorSettled(g, owner) {
			g.active = true
		}
	}

	for id, a := range g.transitionAuthorizations {
		if _, intent := g.transitionResumes[id]; intent {
			continue
		}
		g.active = true
		if _, claimed := g.transitionOwners[a.Execution.Request.Command.Manifest.Source.SuspendOperationID]; !claimed {
			resources := a.Execution.Request.Command.Manifest.Resources
			g.diskMiB += resources.MemoryMiB + resources.DiskMiB + 64
		}
	}
	return g, nil
}

func (m *PersistentManager) checkpointOpenLocked(ctx context.Context) error {
	if m.closed || m.ctx.Err() != nil {
		return ErrRecoveryRequired
	}
	if m.lock == nil {
		if m.session != nil {
			return ErrRecoveryRequired
		}
		lock, e := persistentProfileLock(m.p)
		if e != nil {
			return e
		}
		m.lock = lock
	}
	if m.session != nil {
		return nil
	}
	g, e := readCheckpointSuccessorProjection(ctx, m.p)
	if e != nil {
		return e
	}
	if g.active {
		return ErrRecoveryRequired
	}
	latest, e := currentSuspendedCapture(g)
	if e != nil {
		return e
	}
	if latest != nil {
		m.active = PersistentStatus{OperationID: latest.Command.Source.StartOperationID, CommandSHA256: latest.Command.Source.StartCommandSHA256, State: "suspended", GuestBootID: latest.Command.Source.GuestBootID}
	}
	return nil
}

// currentSuspendedCapture returns the workspace's one unclaimed suspended
// capture, or nil when there is none. More than one is recovery required. The
// caller must have checked that the projection holds no active work.
func currentSuspendedCapture(g checkpointProjection) (*SuspendResult, error) {
	var latest *SuspendResult
	for id, r := range g.suspended {
		if _, consumed := g.transitionOwners[id]; consumed {
			// A settled transition consumed this capture; its successor is the
			// suspended checkpoint, never this one.
			continue
		}
		if g.owners[id].Resume == nil {
			if latest != nil {
				return nil, ErrRecoveryRequired
			}
			copy := r
			latest = &copy
		}
	}
	return latest, nil
}
func (m *PersistentManager) LookupSuspend(ctx context.Context, c SuspendCommand) (SuspendResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z SuspendResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	g, e := readCheckpointAccountingProjection(ctx, m.p)
	if e != nil {
		return z, false, e
	}
	r, ok := g.suspended[c.Source.SuspendOperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	return r, true, nil
}
func (m *PersistentManager) LookupResume(ctx context.Context, c ResumeCommand) (ResumeResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z ResumeResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	g, e := readCheckpointSuccessorProjection(ctx, m.p)
	if e != nil {
		return z, false, e
	}
	r, ok := g.resumed[c.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !r.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	return r, true, nil
}
