package snapshotpublication

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
)

// Re-listing the same names cannot establish that the saved marks still
// describe the pinned manifests. Exercise both saved marking states.
func TestSweepResumeRechecksSavedProtectorMarks(t *testing.T) {
	for _, name := range []string{"partial replaced", "complete replaced", "partial missing mark", "complete missing mark", "premature complete", "intact"} {
		t.Run(name, func(t *testing.T) {
			f := newCollectFixture(t)
			target, orphan := partialUpload(t, f)
			// Stop before the cursor can advance over any protected keys.
			first := chunkKey("project", hexDigest("0", 1))
			f.put(t, first, []byte("debt"))
			plan := CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}
			cp := &controlPlane{t: t, sweep: true}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := newSweeper(f)
			partial := name == "partial replaced" || name == "partial missing mark" || name == "premature complete"
			checkpoint := func(p CollectionProgress) error {
				err := cp.checkpoint(p)
				if p.Window != nil && p.Window.MarksComplete != partial {
					cancel()
				}
				return err
			}
			if _, err := f.engine.CollectRun(ctx, r, plan, CollectionRun{CheckpointEvery: 1, Checkpoint: checkpoint}); !errors.Is(err, context.Canceled) || len(r.deleted) != 0 || cp.accepted.Window == nil {
				t.Fatalf("expected interruption before deletion: %+v %v", cp.accepted, err)
			}
			from := copyProgress(cp.accepted)
			switch name {
			case "partial replaced", "complete replaced":
				f.put(t, manifestKey("project", collectA), []byte("replacement"))
			case "partial missing mark", "complete missing mark":
				from.Window.Marked = base64.StdEncoding.EncodeToString(make([]byte, (from.Window.Keys+7)/8))
			case "premature complete":
				from.Window.MarksComplete = true
			}
			if !from.ValidFor(true, "project") {
				t.Fatal("expected a structurally valid checkpoint")
			}
			report, err := f.engine.CollectRun(t.Context(), r, plan, CollectionRun{From: from})
			if name == "intact" {
				if err != nil || len(r.deleted) != 2 || r.deleted[0] != first || r.deleted[1] != orphan || report.RetainedSharedChunks != 3 || report.DeletedChunks != 2 {
					t.Fatalf("intact replay %+v %v", report, err)
				}
			} else if !errors.Is(err, ErrRetained) || len(r.deleted) != 0 || !f.has(first) || !f.has(orphan) || !f.has(f.onlyA) || !f.has(f.onlyB) {
				t.Fatalf("uncertain replay deleted %v, error %v", r.deleted, err)
			}
		})
	}
}
