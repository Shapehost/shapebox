// Package admissiontest supplies deterministic CP admission responses with
// golden command hashes. The operator's `shapebox checkpoint command-hash` tests
// and the node-agent delivery tests both assert the same literals, so a change
// to either side's hash semantics fails both. It holds no runtime or authority.
package admissiontest

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// Case is one admission response as the CP writes it and the selection the
// node-agent delivery must be given for it.
type Case struct {
	Kind          string
	Envelope      string // the response's top-level field: "checkpoint" or "disposal"
	Body          []byte
	NodeCommand   string
	Phase         string
	OperationID   string
	CheckpointID  string
	NodeID        string
	CommandSHA256 string // golden literal
}

// Golden command hashes. They pin the typed SHA256() canonicalization of each
// fixture; update them only together with a deliberate hash-format change.
// The on-host rename (rename slice R8) changed the helper cgroup paths the
// fixtures' evidence binds, so all ten were re-measured with it.
var golden = map[string]string{
	"resume-retirement":               "6355d13ccd24e488c88d5662face3911a73dab931e3620af2babbb80f5887e59",
	"resume-disposal":                 "44d54c29d3e89fe4db7194f699fec3ab6fa7b090ae383146cbd185375c68a0bf",
	"transition-resume":               "4bca4861e4d90ecdc14835fd726233eae070433c75c420a4a8b87ad5a03d8ee5",
	"transition-collect":              "a0ffc8f06a9d41496d98904110de2d7735c2925338707655b6dcbaa632ae5a73",
	"transition-cleanup":              "094a12dcfa6602151ed8159de2076d82928cf9692c506df20ff9b9cb35540878",
	"transition-terminal":             "1649dd177b2d2d92c86c50571a2774f8643949b726bfcf0989c773e72845bf54",
	"transition-ambiguous":            "e1781e8a4cbf6000b5ef2cf292f5f6e6716be786f6c16f61c86da7123f54f877",
	"transition-disposal":             "61b4d8f11e47f9673a4c12af05c5d0012004ec17c95f18560109780d58adb6ba",
	"transition-ambiguous-disposal":   "b0258728f8b42279ebeffefc0e947a7a66310fdd3486edcd4ac32962cc4e5767",
	"transition-predecessor-disposal": "d204edf9f467b77a6231c786052784b735778b5a4b5de73914174edfec993e44",
}

func response(field string, v any) []byte {
	// httpapi writeJSON uses json.Encoder, which appends a newline.
	raw, err := json.Marshal(map[string]any{field: v, "replayed": false})
	if err != nil {
		panic(err)
	}
	return append(raw, '\n')
}

// TransitionCommand is the v7 machine command whose transition payload is the
// collection fixture's resume, with source artifacts bound to the target
// qualification (as internal/nodeclient's transition delivery tests build it).
func TransitionCommand() machines.Command {
	collect, _ := transitiontest.Collect()
	q := collect.Resume.Command
	a := q.Evidence.Target.Qualification.Artifacts
	src := &q.Manifest.Source
	src.KernelSHA256, src.RootFSSHA256, src.DataDiskSHA256, src.InitrdSHA256, src.FirecrackerSHA256, src.JailerSHA256 = a.Kernel, a.RootFS, a.DataDisk, a.Initrd, a.Firecracker, a.Jailer
	q.ManifestSHA256 = q.Manifest.SHA256()
	q.PriorOwnership.ManifestSHA256 = q.ManifestSHA256
	for i := range q.PriorOwnership.RetiredAttempts {
		q.PriorOwnership.RetiredAttempts[i].ManifestSHA256 = q.ManifestSHA256
	}
	q.Identity.PreviousRetirementSHA256 = q.PriorOwnership.RetiredAttempts[len(q.PriorOwnership.RetiredAttempts)-1].SHA256()
	q.Proof.ManifestSHA256 = q.ManifestSHA256
	q.Proof.PriorOwnershipSHA256 = checkpoint.OwnershipSHA256(q.PriorOwnership)
	q.Evidence.ManifestSHA256 = q.ManifestSHA256
	q.Evidence.ExpectedOwnershipSHA256 = q.Proof.PriorOwnershipSHA256
	q.Proof.EvidenceSHA256 = q.Evidence.SHA256()
	m := q.Manifest
	shape := m.Resources
	prior := q.PriorOwnership.RetiredAttempts[len(q.PriorOwnership.RetiredAttempts)-1].Resume
	artifacts, _ := json.Marshal(q.Evidence.Target.Qualification.Artifacts)
	c := machines.Command{Version: 7, Action: "machine.checkpoint-transition", MachineID: m.Source.MachineID, NodeID: m.Source.NodeID, OperationID: q.Identity.OperationID, AssignmentID: q.Identity.AssignmentID, Epoch: 1, Generation: q.Identity.MachineGeneration, NodeGeneration: q.Identity.NodeGenerationSHA256, PreviousOperationID: prior.OperationID, PreviousCommandSHA256: prior.CommandSHA256, DiskOwnerOperationID: m.Source.DiskOwnerOperationID, Artifacts: artifacts, ReservedVCPUs: shape.VCPUs, ReservedMemoryMiB: shape.MemoryMiB + shape.OverheadMiB, ReservedDiskMiB: shape.DiskBudgetMiB(), Template: machines.TemplateSpec{Name: "transition", Pool: "lab", ArtifactPolicyID: q.TargetArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}, CheckpointTransition: &q}
	q.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() || c.SHA256() == "" {
		panic("invalid transition command fixture")
	}
	return c
}

// ResumeCommand is the v5 machine command carrying the ordinary resume r
// (such as transitiontest.OrdinaryResume), with r bound to the command's
// preimage as the CP issues it. The bound resume is *CheckpointResume.
func ResumeCommand(r hostruntime.ResumeCommand) machines.Command {
	m := r.Manifest
	s, shape, i := m.Source, m.Resources, r.Identity
	artifacts, _ := json.Marshal(hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: s.FirecrackerSHA256, Jailer: s.JailerSHA256, Kernel: s.KernelSHA256, RootFS: s.RootFSSHA256, DataDisk: s.DataDiskSHA256, Initrd: s.InitrdSHA256})
	c := machines.Command{Version: 5, Action: "machine.resume", MachineID: s.MachineID, NodeID: s.NodeID, OperationID: i.OperationID, AssignmentID: i.AssignmentID, Epoch: i.AssignmentEpoch, Generation: i.MachineGeneration, NodeGeneration: i.NodeGenerationSHA256, PreviousOperationID: s.StartOperationID, PreviousCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, Artifacts: artifacts, ReservedVCPUs: shape.VCPUs, ReservedMemoryMiB: shape.MemoryMiB + shape.OverheadMiB, ReservedDiskMiB: shape.DiskBudgetMiB(), Template: machines.TemplateSpec{Name: "resume", Pool: "lab", ArtifactPolicyID: s.ArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}, CheckpointResume: &r}
	r.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() || c.SHA256() == "" {
		panic("invalid resume command fixture")
	}
	return c
}

// ResumeDisposal is a valid disposal of the fixture's completed retirement.
func ResumeDisposal() hostruntime.CheckpointResumeDisposalCommand {
	_, r := transitiontest.Resume()
	q := hostruntime.CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("6", 32), Retirement: r, IssuedAt: r.CompletedAt.Add(time.Second)}
	if !q.Valid() {
		panic("invalid resume disposal fixture")
	}
	return q
}

// Cases returns one admission response per supported kind.
func Cases() []Case {
	var out []Case
	add := func(kind, field string, v any, node, phase, op, checkpointID, nodeID string) {
		out = append(out, Case{Kind: kind, Envelope: field, Body: response(field, v), NodeCommand: node, Phase: phase, OperationID: op, CheckpointID: checkpointID, NodeID: nodeID, CommandSHA256: golden[kind]})
	}
	_, retirement := transitiontest.Resume()
	rc := retirement.Command
	created := rc.IssuedAt
	add("resume-retirement", "checkpoint", machines.CheckpointOperation{ID: rc.Resume.Manifest.CheckpointID, ProjectID: "project_1", MachineID: rc.Resume.Manifest.Source.MachineID, NodeID: rc.Resume.Manifest.Source.NodeID, State: "resume_retiring", ResumeRetirementCommand: &rc, CreatedAt: created}, "checkpoint-recovery-deliver", "resume-retirement", rc.OperationID, rc.Resume.Manifest.CheckpointID, rc.Resume.Manifest.Source.NodeID)

	d := ResumeDisposal()
	dc := d.Retirement.Command
	add("resume-disposal", "disposal", machines.ResumeDisposalOperation{OperationID: d.OperationID, CheckpointID: dc.Resume.Manifest.CheckpointID, RetirementOperationID: dc.OperationID, ResumeOperationID: dc.Resume.Identity.OperationID, ReservationKind: "attempt_additional", CopyDiskMiB: d.CopyBudgetMiB(), Command: d}, "checkpoint-recovery-deliver", "resume-disposal", d.OperationID, dc.Resume.Manifest.CheckpointID, dc.Resume.Manifest.Source.NodeID)

	t := TransitionCommand()
	add("transition-resume", "checkpoint", machines.TransitionOperation{CheckpointID: t.CheckpointTransition.Manifest.CheckpointID, Command: t}, "checkpoint-transition-resume", "", t.OperationID, t.CheckpointTransition.Manifest.CheckpointID, t.NodeID)

	collect, _ := transitiontest.Collect()
	cm := collect.Resume.Command.Manifest
	add("transition-collect", "checkpoint", machines.TransitionCollectOperation{CheckpointID: cm.CheckpointID, Command: collect}, "checkpoint-transition-deliver", "transition-collect", collect.OperationID, cm.CheckpointID, cm.Source.NodeID)

	cleanup := transitiontest.Cleanup()
	add("transition-cleanup", "checkpoint", machines.TransitionCleanupOperation{CheckpointID: cleanup.Checkpoints[0].CheckpointID, Command: cleanup}, "checkpoint-transition-deliver", "transition-cleanup", cleanup.OperationID, cleanup.Checkpoints[0].CheckpointID, cleanup.NodeID)

	terminal := transitiontest.Terminal()
	tm := terminal.Resume.Manifest
	add("transition-terminal", "checkpoint", machines.TransitionTerminalOperation{CheckpointID: tm.CheckpointID, Command: terminal}, "checkpoint-transition-deliver", "transition-terminal", terminal.OperationID, tm.CheckpointID, tm.Source.NodeID)

	ambiguousDisposal := transitiontest.AmbiguousDisposal()
	ambiguous := ambiguousDisposal.Retirement.Command
	am := ambiguous.Execution.Request.Command.Manifest
	add("transition-ambiguous", "checkpoint", machines.TransitionAmbiguousOperation{CheckpointID: am.CheckpointID, Command: ambiguous}, "checkpoint-transition-deliver", "transition-ambiguous", ambiguous.OperationID, am.CheckpointID, am.Source.NodeID)

	disposal := transitiontest.Disposal()
	dm := disposal.Retirement.Command.Resume.Manifest
	add("transition-disposal", "checkpoint", machines.TransitionDisposalOperation{CheckpointID: dm.CheckpointID, Command: disposal}, "checkpoint-transition-deliver", "transition-disposal", disposal.OperationID, dm.CheckpointID, dm.Source.NodeID)

	add("transition-ambiguous-disposal", "checkpoint", machines.TransitionAmbiguousDisposalOperation{CheckpointID: am.CheckpointID, Command: ambiguousDisposal}, "checkpoint-transition-deliver", "transition-ambiguous-disposal", ambiguousDisposal.OperationID, am.CheckpointID, am.Source.NodeID)

	predecessor := transitiontest.PredecessorDisposal()
	pm := predecessor.Transition.Manifest
	add("transition-predecessor-disposal", "checkpoint", machines.TransitionPredecessorDisposalOperation{CheckpointID: pm.CheckpointID, Command: predecessor}, "checkpoint-transition-deliver", "transition-predecessor-disposal", predecessor.OperationID, pm.CheckpointID, pm.Source.NodeID)
	return out
}
