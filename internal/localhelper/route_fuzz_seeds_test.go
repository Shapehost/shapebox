package localhelper

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// helperRouteRequests builds, for the routes whose request transitiontest
// cannot fill well enough to pass the handler's own validation, one request
// that does: a valid command for the helper's trusted node, with a grant of
// the right shape signed by a key the fuzz trust does not accept. So each
// seed gets past decoding and validation and is refused at the grant check,
// and the fuzzer mutates from there (SEC-14 part 2). The builders are the
// package's handler-test fixtures.
func helperRouteRequests(tb testing.TB, node string) map[string]any {
	tb.Helper()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		tb.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		tb.Fatal(e)
	}
	must := func(g executiongrant.Grant, e error) executiongrant.Grant {
		if e != nil {
			_, file, line, _ := runtime.Caller(1)
			tb.Fatalf("%s:%d: seed grant: %v", file, line, e)
		}
		return g
	}
	hashOf := func(h string, e error) string {
		tb.Helper()
		if e != nil {
			tb.Fatal(e)
		}
		return h
	}
	id := func(s string) string { return strings.Repeat(s, 32) }
	sha := func(s string) string { return strings.Repeat(s, 64) }
	now := time.Now().UTC()
	until := now.Add(20 * time.Second)
	out := map[string]any{}
	const rt = "/v1/linux-runtime/"

	// Persistent runtime lifecycle (machines.Command).
	observed := runtimeObservation()
	artifacts, _ := json.Marshal(observed.Generation.Artifacts)
	mc := machines.Command{Version: 1, Action: "machine.create", MachineID: id("1"), OperationID: id("2"), AssignmentID: id("3"), NodeID: node, NodeGeneration: observed.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: id("5"), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
	out[rt+"start"] = RuntimeStartRequest{Command: mc, Grant: must(signer.Sign(mc.SHA256(), node, mc.NodeGeneration, mc.OperationID, now))}
	stopID := id("d")
	out[rt+"authorized-stop"] = RuntimeStopRequest{Command: mc, Grant: must(signer.SignStop(mc.SHA256(), node, mc.NodeGeneration, mc.OperationID, stopID, now)), StopOperationID: stopID}
	deletion := RuntimeDeleteRequest{Command: mc, Grant: must(signer.SignDelete(mc.SHA256(), node, mc.NodeGeneration, mc.OperationID, stopID, now)), DeleteOperationID: stopID}
	for _, p := range []string{"delete", "retained-stopped", "retained-delete"} {
		out[rt+p] = deletion
	}

	// Guest exec, exec jobs, exec retirement, files, PTY.
	ec := guestexec.Command{Version: 1, ExecID: id("1"), ProjectID: id("2"), MachineID: id("3"), AssignmentID: id("4"), StartOperationID: id("5"), StartCommandSHA256: sha("6"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "echo", "seed"}, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	out[rt+"exec"] = RuntimeExecRequest{Command: ec, Grant: must(signer.SignExec(hashOf(ec.SHA256()), node, ec.NodeGenerationSHA256, ec.StartOperationID, ec.ExecID, now))}
	jc := guestexecjob.Command{Kind: guestexecjob.Kind, Version: 1, JobID: id("1"), ProjectID: id("2"), MachineID: id("3"), AssignmentID: id("4"), StartOperationID: id("5"), StartCommandSHA256: sha("6"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "echo", "seed"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 120000, TailBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	out[rt+"exec-job"] = RuntimeExecJobRequest{Action: guestexecjob.ActionStart, Command: jc, Grant: must(signer.SignExecJob(executiongrant.ExecJobScope(guestexecjob.ActionStart), hashOf(jc.SHA256()), node, jc.NodeGenerationSHA256, jc.StartOperationID, jc.JobID, now))}
	window := now.Add(-time.Minute).Unix()
	retire := guestexec.RetirementCommand{Version: 1, RetirementID: id("1"), OwnerOperationID: id("2"), NodeID: node, NodeGenerationSHA256: observed.SHA256, Sequence: 1, RejectThroughUnix: now.Unix(), Entries: []guestexec.RetirementEntry{{ExecID: id("3"), CommandSHA256: sha("4"), StartOperationID: id("5"), RequestWindowUnix: window, ExpiresAt: time.Unix(window, 0).UTC().Add(time.Minute), ResultSHA256: sha("6"), Status: "completed"}}}
	out[rt+"exec-retirement"] = RuntimeExecRetirementRequest{Command: retire, Grant: must(signer.SignExecRetirement(hashOf(retire.SHA256()), node, retire.NodeGenerationSHA256, retire.OwnerOperationID, retire.RetirementID, now))}
	data := []byte("seed")
	fc := guestfile.Command{Version: 1, FileID: id("1"), ProjectID: id("2"), MachineID: id("3"), AssignmentID: id("4"), StartOperationID: id("5"), StartCommandSHA256: sha("6"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionPut, Name: "sample", Data: data, Size: len(data), ContentSHA256: guestfile.ContentHash(data), TimeoutMS: 1000, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	out[rt+"file"] = RuntimeFileRequest{Command: fc, Grant: must(signer.SignFile(hashOf(fc.SHA256()), node, fc.NodeGenerationSHA256, fc.StartOperationID, fc.FileID, now))}
	pid := guestpty.Identity{SessionID: id("1"), OpenID: id("2"), ProjectID: id("3"), MachineID: id("4"), AssignmentID: id("5"), StartOperationID: id("6"), StartCommandSHA256: sha("7"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: id("a")}
	pq := guestpty.Request{Version: 1, Op: "input", Identity: pid, WriterLease: id("b"), Sequence: 1, Data: data}
	out[rt+"pty"] = RuntimePTYRequest{Request: pq, Grant: must(signer.SignPTY(hashOf(pq.SHA256()), node, pid.NodeGenerationSHA256, pid.StartOperationID, pid.SessionID, now))}
	pd := guestpty.Discovery{Version: 1, ProjectID: pid.ProjectID, MachineID: pid.MachineID, AssignmentID: pid.AssignmentID, StartOperationID: pid.StartOperationID, StartCommandSHA256: pid.StartCommandSHA256, NodeID: node, NodeGenerationSHA256: pid.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1}
	out[rt+"pty-discovery"] = RuntimePTYDiscoveryRequest{Discovery: pd, Grant: must(signer.SignPTYDiscovery(hashOf(pd.SHA256()), node, pd.NodeGenerationSHA256, pd.StartOperationID, now))}

	// Snapshots.
	sc := snapshotFixtureCommand(observed)
	sc.SourceNodeID = node
	out[rt+"snapshot"] = RuntimeSnapshotRequest{Command: sc, Grant: must(signer.SignSnapshot(executiongrant.SnapshotCreateScope, sc.SHA256(), node, sc.SourceNodeGenerationSHA256, sc.OperationID, now))}
	out[rt+"snapshot-lookup"] = sc

	// Desktop and preview bridges: discover, open and renew.
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	dq := guestdesktop.Discovery{Version: guestdesktop.Version, Runtime: guestdesktop.Runtime{ProjectID: id("1"), MachineID: id("2"), AssignmentID: id("3"), StartOperationID: id("4"), StartCommandSHA256: sha("5"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1}, Policy: guestdesktop.FixedPolicy(), SessionID: id("6"), ChallengeID: id("7"), Mode: guestdesktop.ModeView}
	did := guestdesktop.Identity{Runtime: dq.Runtime, Policy: dq.Policy, Epochs: guestdesktop.Epochs{GuestBootID: boot, AgentEpoch: id("8"), DesktopEpoch: id("9")}, SessionID: dq.SessionID, AttachmentID: id("a"), Mode: guestdesktop.ModeView}
	dopen := guestdesktop.Open{Version: guestdesktop.Version, Identity: did, ExpiresAt: until}
	drenew := guestdesktop.Renew{Version: guestdesktop.Version, Identity: did, ExpiresAt: until}
	out[desktopPrefix+"discover"] = desktopRequest{Discovery: &dq, Grant: must(signer.SignDesktopDiscovery(dq, now))}
	out[desktopPrefix+"open"] = desktopRequest{Open: &dopen, Grant: must(signer.SignDesktopOpen(dopen, now))}
	out[desktopPrefix+"renew"] = desktopRequest{Renew: &drenew, Grant: must(signer.SignDesktopRenew(drenew, now))}
	vq := guestpreview.Discovery{Version: guestpreview.Version, Runtime: guestpreview.Runtime{ProjectID: id("1"), MachineID: id("2"), AssignmentID: id("3"), StartOperationID: id("4"), StartCommandSHA256: sha("5"), NodeID: node, NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, RouteID: id("6"), ChallengeID: id("7")}
	vid := guestpreview.Identity{Runtime: vq.Runtime, Target: vq.Target, Epochs: guestpreview.Epochs{GuestBootID: boot, AgentEpoch: id("8")}, RouteID: vq.RouteID, AttachmentID: id("a")}
	vopen := guestpreview.Open{Version: guestpreview.Version, Identity: vid, ExpiresAt: until}
	vrenew := guestpreview.Renew{Version: guestpreview.Version, Identity: vid, ExpiresAt: until}
	out[previewPrefix+"discover"] = previewRequest{Discovery: &vq, Grant: must(signer.SignPreviewDiscovery(vq, now))}
	out[previewPrefix+"open"] = previewRequest{Open: &vopen, Grant: must(signer.SignPreviewOpen(vopen, now))}
	out[previewPrefix+"renew"] = previewRequest{Renew: &vrenew, Grant: must(signer.SignPreviewRenew(vrenew, now))}

	// Checkpoint and transition routes (transitiontest-derived commands). The
	// commands stamp their own issue time, so the preparation windows start
	// after they are built.
	resume, _ := transitiontest.Resume()
	dc, retirement, ambiguous, ambiguousDisposal := disposalHelperCommand(), retirementHelperCommand(), transitionAmbiguousHelperCommand(), transitionAmbiguousDisposalHelperCommand()
	disposal, predecessor, terminal := transitionDisposalHelperCommand(), transitionPredecessorDisposalHelperCommand(), transitionTerminalHelperCommand()
	ordinaryCleanup, ordinaryDisposal, ordinaryRecovery, repair := ordinaryCleanupHelperCommand(), ordinaryDisposalHelperCommand(), ordinaryHelperCommand(), ordinaryRepairHelperCommand()
	probe := helperRecoveryProbe()
	refusal, _ := helperPrelaunchFixture()
	now = time.Now().UTC()
	until = now.Add(20 * time.Second)
	ck := func(scope, hash string) executiongrant.Grant {
		g, e := signer.SignCheckpoint(scope, hash, node, resume.Identity.NodeGenerationSHA256, resume.Identity.OperationID, now, until)
		if e != nil {
			_, file, line, _ := runtime.Caller(1)
			tb.Fatalf("%s:%d: seed grant: %v (hash %q)", file, line, e, hash)
		}
		return g
	}
	const ckp = checkpointPrefix
	collect, _ := transitiontest.Collect()
	tc := collect.Resume.Command
	out[transitionEvidencePath] = hostruntime.TransitionEvidenceRequest{Version: 1, NodeID: tc.Evidence.NodeID, Manifest: tc.Manifest, PriorOwnership: tc.PriorOwnership, Policy: tc.Policy, SourceChallengeID: id("a"), TargetChallengeID: id("b")}
	out[ckp+"recovery-probe"] = RuntimeCheckpointRecoveryRequest{Probe: probe, Grant: ck(executiongrant.CheckpointRecoveryProbeScope, probe.SHA256())}
	sq := helperSuspendRecoveryProbe()
	out[ckp+"suspend-recovery-probe"] = RuntimeSuspendRecoveryProbeRequest{Probe: sq, Grant: ck(executiongrant.CheckpointSuspendRecoveryProbeScope, sq.SHA256())}
	sa := helperSuspendAbortCommand()
	out[ckp+"suspend-abort"] = RuntimeSuspendAbortRequest{Command: sa, Grant: ck(executiongrant.CheckpointSuspendAbortScope, sa.SHA256())}
	out[ckp+"suspend-abort-lookup"] = RuntimeSuspendAbortRequest{Command: sa}
	sd := helperSuspendDisposalCommand()
	out[ckp+"suspend-residue-dispose"] = RuntimeSuspendResidueDisposalRequest{Command: sd, Grant: ck(executiongrant.CheckpointSuspendResidueDisposalScope, sd.SHA256())}
	out[ckp+"suspend-residue-dispose-lookup"] = RuntimeSuspendResidueDisposalRequest{Command: sd}
	out[ckp+"refusal-probe"] = checkpointRefusalRequest{Probe: refusal, Grant: ck(executiongrant.CheckpointResumeRefusalProbeScope, refusal.SHA256())}
	stopRequest := helperDamageStopRequest(tb, signer)
	out[damagePath] = stopRequest.Startup.Command
	out[ckp+"damage-stop"] = stopRequest
	out[ckp+"damage-startup-lookup"] = hostruntime.DamageStartupRef{OperationID: stopRequest.Startup.Status.OperationID, CommandSHA256: stopRequest.Startup.Status.CommandSHA256}
	out[ckp+"damage-startup-manage"] = stopRequest.Startup
	damageQ := hostruntime.CheckpointDamageProbe{Version: 1, ChallengeID: id("6"), Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: refusal.Resume, IssuedAt: now, ExpiresAt: until}
	out[ckp+"damage-probe"] = RuntimeCheckpointDamageProbeRequest{Probe: damageQ, Grant: ck(executiongrant.CheckpointDamageProbeScope, damageQ.SHA256())}
	fence := helperDamageFenceCommand()
	out[ckp+"damage-fence"] = RuntimeCheckpointDamageFenceRequest{Command: fence, Grant: ck(executiongrant.CheckpointDamageFenceScope, fence.SHA256())}
	out[ckp+"damage-fence-lookup"] = checkpointDamageFenceLookupRequest{Command: fence}

	out[ckp+"resume-disposal-lookup"] = checkpointResumeDisposalLookupRequest{Command: dc}
	dprep := hostruntime.CheckpointResumeDisposalPreparationRequest{Version: 1, Command: dc, IssuedAt: now, ExpiresAt: until}
	out[ckp+"resume-disposal-prepare"] = checkpointResumeDisposalPrepareRequest{Request: dprep, Grant: ck(executiongrant.CheckpointResumeDisposalPrepareScope, dprep.SHA256())}
	dx := hostruntime.CheckpointResumeDisposalExecution{Command: dc, Preparation: hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: dc.SHA256(), RequestSHA256: dprep.SHA256(), SessionID: id("c"), InventorySHA256: sha("a"), PreparedAt: now, ExpiresAt: until}}
	out[ckp+"resume-disposal"] = checkpointResumeDisposalExecuteRequest{Execution: dx, Grant: ck(executiongrant.CheckpointResumeDisposalScope, dx.SHA256())}
	rprep := hostruntime.CheckpointResumeRetirementPreparationRequest{Version: 1, Command: retirement, IssuedAt: now, ExpiresAt: until}
	out[ckp+"resume-retirement-prepare"] = checkpointResumeRetirementPrepareRequest{Request: rprep, Grant: ck(executiongrant.CheckpointResumeRetirementPrepareScope, rprep.SHA256())}
	aprep := hostruntime.TransitionAmbiguousPreparationRequest{Version: 1, Command: ambiguous, IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-ambiguous-prepare"] = checkpointTransitionAmbiguousPrepareRequest{Request: aprep, Grant: ck(executiongrant.CheckpointTransitionAmbiguousPrepareScope, aprep.SHA256())}
	adprep := hostruntime.TransitionAmbiguousDisposalPreparationRequest{Version: 1, Command: ambiguousDisposal, IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-ambiguous-disposal-prepare"] = checkpointTransitionAmbiguousDisposalPrepareRequest{Request: adprep, Grant: ck(executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, adprep.SHA256())}
	tdprep := hostruntime.TransitionDisposalPreparationRequest{Version: 1, Command: disposal, IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-disposal-prepare"] = checkpointTransitionDisposalPrepareRequest{Request: tdprep, Grant: ck(executiongrant.CheckpointTransitionDisposalPrepareScope, tdprep.SHA256())}
	pdprep := hostruntime.TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: predecessor, IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-predecessor-disposal-prepare"] = checkpointTransitionPredecessorDisposalPrepareRequest{Request: pdprep, Grant: ck(executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, pdprep.SHA256())}
	ttprep := hostruntime.TransitionTerminalPreparationRequest{Version: 1, Command: terminal, IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-terminal-prepare"] = checkpointTransitionTerminalPrepareRequest{Request: ttprep, Grant: ck(executiongrant.CheckpointTransitionTerminalPrepareScope, ttprep.SHA256())}

	cleanup := hostruntime.TransitionCleanupExecution{Version: 1, Command: transitiontest.Cleanup(), DeliveryID: id("a"), IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-cleanup"] = TransitionCleanupRequest{cleanup, ck(executiongrant.CheckpointTransitionCleanupScope, cleanup.SHA256())}
	cc, _ := transitiontest.Collect()
	collectX := hostruntime.TransitionCollectExecution{Version: 1, Command: cc, DeliveryID: id("a"), IssuedAt: now, ExpiresAt: until}
	out[ckp+"transition-collect"] = TransitionCollectRequest{collectX, ck(executiongrant.CheckpointTransitionCollectScope, collectX.SHA256())}
	observation := transitiontest.Observation(now)
	out[ckp+"transition-ownership-observation"] = TransitionOwnershipObservationRequest{observation, ck(executiongrant.CheckpointTransitionOwnershipObservationScope, observation.SHA256())}
	resumeQ := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: tc, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	out[ckp+"transition-resume-prepare"] = transitionResumePrepareRequest{resumeQ, ck(executiongrant.CheckpointTransitionPrepareScope, resumeQ.SHA256())}
	resumeX := hostruntime.TransitionResumeExecution{Version: 1, Request: resumeQ, Preparation: resumePreparation(resumeQ)}
	out[ckp+"transition-resume"] = hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: resumeX, Grant: ck(executiongrant.CheckpointTransitionResumeScope, resumeX.SHA256())}

	ocq := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: ordinaryCleanup, IssuedAt: now, ExpiresAt: until}
	out[ckp+"ordinary-resume-cleanup-prepare"] = ordinaryResumeCleanupPrepareRequest{Request: ocq, Grant: ck(executiongrant.OrdinaryResumeCleanupPrepareScope, ocq.SHA256())}
	odq := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: ordinaryDisposal, IssuedAt: now, ExpiresAt: until}
	out[ckp+"ordinary-resume-disposal-prepare"] = ordinaryResumeDisposalPrepareRequest{Request: odq, Grant: ck(executiongrant.OrdinaryResumeDisposalPrepareScope, odq.SHA256())}
	orq := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: ordinaryRecovery, IssuedAt: now, ExpiresAt: until}
	out[ckp+"ordinary-resume-recovery-prepare"] = ordinaryResumeRecoveryPrepareRequest{Request: orq, Grant: ck(executiongrant.OrdinaryResumeRecoveryPrepareScope, orq.SHA256())}
	orrq := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: repair, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: repair.Command, IssuedAt: now, ExpiresAt: until}}
	out[ckp+"ordinary-resume-recovery-repair-prepare"] = ordinaryResumeRecoveryRepairPrepareRequest{Request: orrq, Grant: ck(executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, orrq.SHA256())}
	// Reboot recovery: no package fixture builds a valid graph-bound command,
	// so the seeds are version 3 executions, which decode and then get the
	// handler's typed version 3 refusal.
	v3 := hostruntime.RebootRegistrationVersion3
	out[rebootRetirementPath] = hostruntime.RebootRetirementExecution{Command: hostruntime.RebootRetirementCommand{Version: 2, Registration: hostruntime.RecoveryRootRegistration{Version: v3}}}
	out[rebootPreparePath] = out[rebootRetirementPath]
	out[rebootCollectionPath] = hostruntime.RebootCollectionExecution{Command: hostruntime.RebootCollectionCommand{Version: 1, Registration: hostruntime.RecoveryRootRegistration{Version: v3}}}
	return out
}
