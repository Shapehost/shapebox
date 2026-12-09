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
var golden = map[string]string{
	"resume-retirement":               "08cdb0674d2de2fd435248cbdf4f321234c4a9d6da2a1427c4d9f1c36cbbbba3",
	"resume-disposal":                 "2412450e84f8398eeb60e86c72b9f1273a68597585560f86b9825bf684ec4dd5",
	"transition-resume":               "4a52024859e02ace68beded10429086ec74988db8066ddc73ee04345a4dbdd01",
	"transition-collect":              "4862beb45df1c189f1dc5f4575f6882af141a93ef7a660fa2172417942e3a15f",
	"transition-cleanup":              "a01ef1a9791cb05f70b5676ac7299157138ea9bf5329e91111640477952cc07b",
	"transition-terminal":             "b4753bf5c1f15e074930127e43e7d9494d82f8f80bd5269c8df25de2fd236c43",
	"transition-ambiguous":            "5bd1db6ba7447363c0ba2ff12287b372cc2f58969eeacffab37610d14dc2490f",
	"transition-disposal":             "d40a7f856cea158b379cc1f3209426156eaa5fe65fb94bb665f9fe1c43be9369",
	"transition-ambiguous-disposal":   "9a8e4f084e21c8f2c201ada8da3968d78b2f32535ddd90ecf0e174a983a45627",
	"transition-predecessor-disposal": "5357cde79ab01e15688080dd80cb2cd26c1fe146ffc3c314c3226ddcc801e9fb",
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
