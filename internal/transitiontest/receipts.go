package transitiontest

import (
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The node's executions and receipts for the fixture commands. Each one is
// valid for the command it embeds, so a transport test can send it past the
// CP's receipt self-consistency check to the record lookup behind it (the
// cross-node authorization matrix, findings register SEC-63). None of them
// is valid for a command the CP issued; they carry no host evidence.

// AmbiguousOperationID is the ambiguous retirement's operation identifier in
// the Ambiguous* builders below. AmbiguousDisposal keeps the terminal
// fixture's identifier, so its golden hash is unchanged; a store that holds
// both lifecycle records needs distinct identifiers.
var AmbiguousOperationID = strings.Repeat("3", 32)

// preparedWindow is the node preparation window of every builder below.
func preparedWindow(at time.Time) (time.Time, time.Time) { return at, at.Add(25 * time.Second) }

func TerminalExecution() hostruntime.TransitionTerminalExecution {
	r := TerminalResult()
	e := hostruntime.TransitionTerminalExecution{Command: r.Command, Preparation: r.Preparation}
	if !e.Valid() {
		panic("invalid terminal execution")
	}
	return e
}

func TerminalResult() hostruntime.TransitionTerminalResult {
	r := Disposal().Retirement
	if !r.ValidFor(r.Command) {
		panic("invalid terminal result")
	}
	return r
}

func DisposalExecution() hostruntime.TransitionDisposalExecution {
	c := Disposal()
	from, until := preparedWindow(c.IssuedAt)
	e := hostruntime.TransitionDisposalExecution{Command: c, Preparation: hostruntime.TransitionDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: from, ExpiresAt: until}}
	if !e.Valid() {
		panic("invalid disposal execution")
	}
	return e
}

func DisposalResult() hostruntime.TransitionDisposalResult {
	e := DisposalExecution()
	r := hostruntime.TransitionDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, QuarantineSHA256: e.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: e.Preparation.PreparedAt.Add(time.Second)}
	if !r.ValidFor(e.Command) {
		panic("invalid disposal result")
	}
	return r
}

func PredecessorDisposalExecution() hostruntime.TransitionPredecessorDisposalExecution {
	c := PredecessorDisposal()
	from, until := preparedWindow(c.IssuedAt)
	e := hostruntime.TransitionPredecessorDisposalExecution{Command: c, Preparation: hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: from, ExpiresAt: until}}
	if !e.Valid() {
		panic("invalid predecessor disposal execution")
	}
	return e
}

func PredecessorDisposalResult() hostruntime.TransitionPredecessorDisposalResult {
	e := PredecessorDisposalExecution()
	r := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, QuarantineSHA256: e.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: e.Preparation.PreparedAt.Add(time.Second)}
	if !r.ValidFor(e.Command) {
		panic("invalid predecessor disposal result")
	}
	return r
}

// Ambiguous is the ambiguous retirement under AmbiguousOperationID: its
// execution, receipt and the disposal command of its copy.
func Ambiguous() (hostruntime.TransitionAmbiguousExecution, hostruntime.TransitionAmbiguousResult, hostruntime.TransitionAmbiguousDisposalCommand) {
	return ambiguous(AmbiguousOperationID)
}

func AmbiguousDisposalExecution() hostruntime.TransitionAmbiguousDisposalExecution {
	_, _, c := Ambiguous()
	from, until := preparedWindow(c.IssuedAt)
	e := hostruntime.TransitionAmbiguousDisposalExecution{Command: c, Preparation: hostruntime.TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: from, ExpiresAt: until}}
	if !e.Valid() {
		panic("invalid ambiguous disposal execution")
	}
	return e
}

func AmbiguousDisposalResult() hostruntime.TransitionAmbiguousDisposalResult {
	e := AmbiguousDisposalExecution()
	q := e.Command
	at := e.Preparation.PreparedAt.Add(time.Second)
	pin, _ := q.Retirement.Command.Prepared.SHA256()
	r := hostruntime.TransitionAmbiguousDisposalResult{Drain: hostruntime.TransitionAmbiguousDrain{Version: 1, CommandSHA256: q.SHA256(), PreparedSHA256: pin, RetirementSHA256: q.Retirement.SHA256(), DrainedAt: at}, Version: 1, Command: q, Preparation: e.Preparation, QuarantineSHA256: q.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: q.CopyBudgetMiB(), CompletedAt: at}
	if !r.ValidFor(q) {
		panic("invalid ambiguous disposal result")
	}
	return r
}

// CleanupOperationID is the cleanup command's operation identifier in
// TransitionCleanup; Cleanup keeps the terminal fixture's.
var CleanupOperationID = strings.Repeat("0b", 16)

// TransitionCleanup is Cleanup under CleanupOperationID with its receipt.
func TransitionCleanup() (hostruntime.TransitionCleanupCommand, hostruntime.TransitionCleanupResult) {
	c := Cleanup()
	c.OperationID = CleanupOperationID
	r := CleanupResult(c, c.IssuedAt.Add(time.Second))
	if !c.Valid() || !r.ValidFor(c) {
		panic("invalid transition cleanup")
	}
	return c, r
}

// ResumeResult is the launched receipt of the collection fixture's resume.
func ResumeResult() hostruntime.TransitionResumeResult {
	c, _ := Collect()
	if !c.Resume.ValidFor(c.Resume.Command) {
		panic("invalid resume result")
	}
	return c.Resume
}

// ResumeRetirementExecution is the execution of the fixture's ordinary
// resume retirement; ResumeRetirementResult is its receipt.
func ResumeRetirementExecution() hostruntime.CheckpointResumeRetirementExecution {
	r := ResumeRetirementResult()
	e := hostruntime.CheckpointResumeRetirementExecution{Command: r.Command, Preparation: r.Preparation}
	if !e.Valid() {
		panic("invalid resume retirement execution")
	}
	return e
}

func ResumeRetirementResult() hostruntime.CheckpointResumeRetirementResult {
	_, r := Resume()
	return r
}

// ResumeRetirementRefusal is a helper refusal (CKP-103) of the fixture's
// ordinary resume retirement command.
func ResumeRetirementRefusal() hostruntime.CheckpointResumeRetirementRefusal {
	r := ResumeRetirementResult()
	out := hostruntime.CheckpointResumeRetirementRefusal{Version: 1, Command: r.Command, RequestSHA256: r.Preparation.RequestSHA256, Reason: hostruntime.ResumeRetirementRefusedPolicy, RefusedAt: r.Preparation.PreparedAt}
	if !out.ValidFor(r.Command) {
		panic("invalid resume retirement refusal")
	}
	return out
}

// ResumeDisposalExecution is the node's execution of a disposal of the
// fixture's resume retirement (such as admissiontest.ResumeDisposal);
// ResumeDisposalResult is its receipt.
func ResumeDisposalExecution(c hostruntime.CheckpointResumeDisposalCommand) hostruntime.CheckpointResumeDisposalExecution {
	from, until := preparedWindow(c.IssuedAt)
	e := hostruntime.CheckpointResumeDisposalExecution{Command: c, Preparation: hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: from, ExpiresAt: until}}
	if !e.Valid() {
		panic("invalid resume disposal execution")
	}
	return e
}

func ResumeDisposalResult(c hostruntime.CheckpointResumeDisposalCommand) hostruntime.CheckpointResumeDisposalResult {
	e := ResumeDisposalExecution(c)
	r := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: c, Preparation: e.Preparation, QuarantineSHA256: c.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: e.Preparation.PreparedAt.Add(time.Second)}
	if !r.ValidFor(c) {
		panic("invalid resume disposal result")
	}
	return r
}

// Refusal is a prelaunch refusal observation of the bound ordinary resume r
// (OrdinaryResume): the host's CPU no longer matches the checkpoint and the
// source runtime has exited. Abort is the abort command for that refusal and
// its receipt.
func Refusal(r hostruntime.ResumeCommand) hostruntime.CheckpointResumeRefusalResult {
	at := r.IssuedAt
	q := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("f", 32), Resume: r, IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}
	compat := r.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	source := r.Manifest.Source
	exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: strings.Repeat("a", 64), ExitedAt: r.Manifest.CreatedAt}
	refusal := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: exit, OwnershipRevision: 1, ObservedAt: at, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if !refusal.ValidFor(q) {
		panic("invalid refusal observation")
	}
	return refusal
}

func Abort(r hostruntime.ResumeCommand) (hostruntime.CheckpointAbortCommand, hostruntime.CheckpointAbortResult) {
	refusal := Refusal(r)
	c := hostruntime.CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("ab", 16), Resume: refusal.Probe.Resume, Refusal: refusal, IssuedAt: refusal.ObservedAt}
	result := hostruntime.CheckpointAbortResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), SourceExit: refusal.SourceExit, OwnershipRevision: 1, CompletedAt: c.IssuedAt}
	if !c.Valid() || !result.ValidFor(c) {
		panic("invalid abort fixture")
	}
	return c, result
}

// DamageDiagnosis is a self-consistent D1 diagnosis of m (CKP-10 S1): every
// object intact except the memory file, and an authentic source pair. It
// carries no host evidence.
func DamageDiagnosis(m checkpoint.Manifest, trigger string, at time.Time) checkpoint.DamageDiagnosis {
	var objects [7]checkpoint.ObjectObservation
	for i, name := range checkpoint.DamageObjectNames {
		observed := checkpoint.ObjectIdentity{Device: 1, Inode: uint64(10 + i), Bytes: 1, Mode: 0100600, UID: 1, Links: 1, SHA256: strings.Repeat("c", 64)}
		objects[i] = checkpoint.ObjectObservation{Name: name, State: checkpoint.ObjectIntact, Observed: &observed}
	}
	objects[2].State = checkpoint.ObjectDigestMismatch
	matches := checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskMatches}
	d := checkpoint.DamageDiagnosis{Version: checkpoint.DamageDiagnosisVersion, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Trigger: trigger, Objects: objects, SourceRoot: matches, SourceData: matches, OwnershipPhase: "source_exited", OwnershipRevision: 1, Class: checkpoint.DamageD1, ObservedAt: at}
	if !d.Valid() {
		panic("invalid damage diagnosis")
	}
	return d
}

// DamageObservation is the helper's answer to a damage probe of r with
// challenge, holding DamageDiagnosis of r's checkpoint.
func DamageObservation(r hostruntime.ResumeCommand, challenge string) hostruntime.CheckpointDamageObservation {
	at := r.IssuedAt
	q := hostruntime.CheckpointDamageProbe{Version: 1, ChallengeID: challenge, Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: r, IssuedAt: at, ExpiresAt: at.Add(hostruntime.CheckpointDamageProbeWindow)}
	o := hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: DamageDiagnosis(r.Manifest, q.Trigger, at)}
	if !o.ValidFor(q) {
		panic("invalid damage observation")
	}
	return o
}

// DamageFence is a CKP-10 S2 damage fence of r built on DamageObservation,
// with the helper's receipt (the same diagnosis, re-run at issue time).
func DamageFence(r hostruntime.ResumeCommand, challenge, operation string) (hostruntime.CheckpointDamageFenceCommand, hostruntime.CheckpointDamageFenceResult) {
	o := DamageObservation(r, challenge)
	c := hostruntime.CheckpointDamageFenceCommand{Version: 1, OperationID: operation, Observation: o, IssuedAt: o.Diagnosis.ObservedAt}
	d := o.Diagnosis
	result := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: d, CompletedAt: c.IssuedAt}
	if !c.Valid() || !result.ValidFor(c) {
		panic("invalid damage fence fixture")
	}
	return c, result
}
