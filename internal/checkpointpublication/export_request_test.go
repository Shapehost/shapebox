package checkpointpublication

import (
	"math"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func exportCase(scope ExportScope) (ExportFacts, ExportRequest) {
	e, _ := publicationFixture()
	s := e.Local.Source
	node := Uploader{s.NodeID, s.NodeGenerationSHA256}
	cmd := ExportCommand{node, strings.Repeat("c", 32), e.Local.CheckpointID, e.LocalManifestSHA256, e.SuspendResultSHA256, e.KVMPlatformSHA256, e.AcknowledgementID}
	f := ExportFacts{HoldKnown: true, Evidence: e, Helper: node, Owner: s, OperationID: cmd.OperationID, AttemptID: strings.Repeat("d", 32), ObservedKVMPlatformSHA256: e.KVMPlatformSHA256}
	r := ExportRequest{Scope: scope, Command: cmd, AttemptID: f.AttemptID}
	if scope != ExportBegin {
		f.Hold = cmd.hold()
	}
	if scope == ExportRead {
		r.Range = ExportRange{"memory", 0, snapshotexport.ChunkBytes}
	}
	if scope == ExportRelease {
		f.TerminalDecisionSHA256 = classFixtureHash("terminal")
		r.TerminalDecisionSHA256 = f.TerminalDecisionSHA256
	}
	return f, r
}

func TestExportRequestIdentity(t *testing.T) {
	other := strings.Repeat("e", 32)
	hash := classFixtureHash("other")
	for _, scope := range []ExportScope{ExportBegin, ExportRead, ExportRelease} {
		t.Run(string(scope), func(t *testing.T) {
			f, r := exportCase(scope)
			if err := CheckExportRequest(f, r, r.binding()); err != nil {
				t.Fatal(err)
			}
			// Recompute the request binding after each substitution. Even an
			// internally consistent request must agree with the independent source.
			for name, change := range map[string]func(*ExportFacts, *ExportRequest){
				"hold unreadable": func(f *ExportFacts, r *ExportRequest) { f.HoldKnown = false; f.Hold = checkpoint.ExportHold{} },
				"helper node B": func(f *ExportFacts, r *ExportRequest) {
					f.Helper.NodeID = "node-B"
					r.Command.Node = f.Helper
					f.Hold = r.Command.hold()
				},
				"request node B": func(f *ExportFacts, r *ExportRequest) { r.Command.Node.NodeID = "node-B" },
				"other generation": func(f *ExportFacts, r *ExportRequest) {
					f.Helper.NodeGenerationSHA256 = hash
					r.Command.Node = f.Helper
					f.Hold = r.Command.hold()
				},
				"disk owner":        func(f *ExportFacts, r *ExportRequest) { f.Owner.DiskOwnerOperationID = other },
				"start operation":   func(f *ExportFacts, r *ExportRequest) { f.Owner.StartOperationID = other },
				"start command":     func(f *ExportFacts, r *ExportRequest) { f.Owner.StartCommandSHA256 = hash },
				"suspend operation": func(f *ExportFacts, r *ExportRequest) { f.Owner.SuspendOperationID = other },
				"suspend command":   func(f *ExportFacts, r *ExportRequest) { f.Owner.SuspendCommandSHA256 = hash },
				"assignment":        func(f *ExportFacts, r *ExportRequest) { f.Owner.AssignmentID = other },
				"project":           func(f *ExportFacts, r *ExportRequest) { f.Owner.ProjectID = other },
				"other checkpoint":  func(f *ExportFacts, r *ExportRequest) { r.Command.CheckpointID = other },
				"manifest":          func(f *ExportFacts, r *ExportRequest) { r.Command.LocalManifestSHA256 = hash },
				"suspend receipt":   func(f *ExportFacts, r *ExportRequest) { r.Command.SuspendResultSHA256 = hash },
				"acknowledgement":   func(f *ExportFacts, r *ExportRequest) { r.Command.AcknowledgementID = other },
				"wrong hold":        func(f *ExportFacts, r *ExportRequest) { f.Hold = r.Command.hold(); f.Hold.CommandSHA256 = hash },
				"operation reuse": func(f *ExportFacts, r *ExportRequest) {
					f.OperationID = f.Owner.SuspendOperationID
					r.Command.OperationID = f.OperationID
					f.Hold = r.Command.hold()
				},
				"old attempt": func(f *ExportFacts, r *ExportRequest) { f.AttemptID = other },
				"other scope": func(f *ExportFacts, r *ExportRequest) { r.Scope = "linux_snapshot_export_read" },
			} {
				fi, ri := f, r
				change(&fi, &ri)
				if CheckExportRequest(fi, ri, ri.binding()) != ErrExportRequest {
					t.Errorf("accepted %s", name)
				}
			}
			for _, change := range []func(*ExportBinding){
				func(b *ExportBinding) { b.Node.NodeID = "node-B" },
				func(b *ExportBinding) { b.Node.NodeGenerationSHA256 = hash },
				func(b *ExportBinding) { b.OperationID = other },
				func(b *ExportBinding) { b.RequestSHA256 = hash },
				func(b *ExportBinding) { b.Scope = "linux_checkpoint_suspend" },
			} {
				b := r.binding()
				change(&b)
				if CheckExportRequest(f, r, b) != ErrExportRequest {
					t.Errorf("accepted substituted binding %+v", b)
				}
			}
			b := r.binding()
			f.AttemptID = other
			r.AttemptID = other
			if CheckExportRequest(f, r, b) != ErrExportRequest || CheckExportRequest(f, r, r.binding()) != nil {
				t.Error("fresh attempt must replace the binding while preserving command identity")
			}
		})
	}
}

func TestExportRequestRange(t *testing.T) {
	f, r := exportCase(ExportRead)
	_, raw, err := f.Evidence.header()
	if err != nil {
		t.Fatal(err)
	}
	a := f.Evidence.Local.Artifacts
	for role, size := range map[string]int64{"root": a.Root.Bytes, "data": a.Data.Bytes, "memory": a.Memory.Bytes, "state": a.State.Bytes, "local-manifest": int64(len(raw))} {
		r.Range = ExportRange{role, size - 1, 1}
		if err := CheckExportRequest(f, r, r.binding()); err != nil {
			t.Error(role, err)
		}
		r.Range.Length++
		if CheckExportRequest(f, r, r.binding()) != ErrExportRequest {
			t.Error("crossed end", role)
		}
	}
	for _, span := range []ExportRange{{"memory", -1, 1}, {"memory", 0, -1}, {"memory", 0, 0}, {"memory", math.MaxInt64, 1}, {"memory", 1, math.MaxInt64}, {"memory", 0, snapshotexport.ChunkBytes + 1}, {"../memory.bin", 0, 1}, {"durable-v1", 0, 1}} {
		r.Range = span
		if CheckExportRequest(f, r, r.binding()) != ErrExportRequest {
			t.Errorf("accepted %+v", span)
		}
	}
	r.Range = ExportRange{"root", 0, 1}
	b := r.binding()
	for _, span := range []ExportRange{{"root", 1, 1}, {"root", 0, 2}, {"data", 0, 1}} {
		r.Range = span
		if CheckExportRequest(f, r, b) != ErrExportRequest || CheckExportRequest(f, r, r.binding()) != nil {
			t.Errorf("range binding %+v", span)
		}
	}
}

func TestExportRequestLifecycle(t *testing.T) {
	begin, br := exportCase(ExportBegin)
	read, rr := exportCase(ExportRead)
	release, tr := exportCase(ExportRelease)
	for _, r := range []ExportRequest{br, rr} {
		if CheckExportRequest(release, tr, r.binding()) != ErrExportRequest {
			t.Error("wrong scope released hold")
		}
	}
	if CheckExportRequest(read, rr, br.binding()) != ErrExportRequest {
		t.Error("begin binding used to read")
	}
	begin.Hold = read.Hold
	if err := CheckExportRequest(begin, br, br.binding()); err != nil {
		t.Fatal(err)
	}
	begin.ObservedKVMPlatformSHA256 = classFixtureHash("drift")
	if CheckExportRequest(begin, br, br.binding()) != ErrExportRequest {
		t.Fatal("platform changed")
	}
	begin.ObservedKVMPlatformSHA256 = begin.Evidence.KVMPlatformSHA256
	for _, r := range []ExportRequest{br, rr} {
		if CheckExportRequest(release, r, r.binding()) != ErrExportRequest {
			t.Error("terminal decision reopened export")
		}
		r.TerminalDecisionSHA256 = tr.TerminalDecisionSHA256
		if CheckExportRequest(read, r, r.binding()) != ErrExportRequest {
			t.Error("unexpected decision")
		}
	}
	if CheckExportRequest(read, tr, tr.binding()) != ErrExportRequest {
		t.Error("no terminal decision")
	}
	release.Hold = checkpoint.ExportHold{}
	if CheckExportRequest(release, tr, tr.binding()) != nil {
		t.Error("release retry")
	}
	read.Hold = checkpoint.ExportHold{}
	if CheckExportRequest(read, rr, rr.binding()) != ErrExportRequest {
		t.Error("read without hold")
	}
	b := tr.binding()
	tr.TerminalDecisionSHA256 = classFixtureHash("another decision")
	if CheckExportRequest(release, tr, tr.binding()) != ErrExportRequest {
		t.Error("substituted decision")
	}
	release.TerminalDecisionSHA256 = tr.TerminalDecisionSHA256
	if CheckExportRequest(release, tr, b) != ErrExportRequest {
		t.Error("replayed release binding")
	}
	br.Range = rr.Range
	tr.Range = rr.Range
	if CheckExportRequest(begin, br, br.binding()) != ErrExportRequest || CheckExportRequest(release, tr, tr.binding()) != ErrExportRequest {
		t.Error("unexpected range")
	}
}
