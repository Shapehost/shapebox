//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// A suspended source has no live runtime and no stopped receipt. Inspect keeps
// answering recovery required; LookupSuspended names the exact current capture.
func TestLookupSuspendedNamesCurrentCapture(t *testing.T) {
	p, s, _, _ := checkpointProjectionFixture(t)
	m := &PersistentManager{ctx: context.Background(), p: p}
	source := s.Command.Source.StartOperationID
	if _, e := m.Inspect(context.Background(), source); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("inspect of a suspended source changed", e)
	}
	got, e := m.LookupSuspended(context.Background(), source)
	if e != nil {
		t.Fatal(e)
	}
	want := SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: source, CommandSHA256: s.Command.Source.StartCommandSHA256, SuspendOperationID: s.Command.Source.SuspendOperationID, CheckpointID: s.Command.CheckpointID}
	if got != want || !got.Valid() {
		t.Fatalf("%+v", got)
	}
	// Another operation in the same workspace is not the suspended source.
	for _, id := range []string{strings.Repeat("c", 32), s.Command.Source.SuspendOperationID} {
		if id == source {
			t.Fatal("fixture collision")
		}
		if _, e := m.LookupSuspended(context.Background(), id); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(id, e)
		}
	}
	if _, e := m.LookupSuspended(context.Background(), "bad"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

// Inconsistent or in-flight record sets keep reporting recovery required.
func TestLookupSuspendedKeepsRecoveryRequired(t *testing.T) {
	t.Run("resume claimed", func(t *testing.T) {
		p, s, r, put := checkpointProjectionFixture(t)
		identity := r.ResumeIdentity()
		put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &s.SourceExit, Resume: &identity})
		m := &PersistentManager{ctx: context.Background(), p: p}
		if _, e := m.LookupSuspended(context.Background(), s.Command.Source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(e)
		}
	})
	t.Run("orphan receipt", func(t *testing.T) {
		p, s, _, _ := checkpointProjectionFixture(t)
		if e := os.Remove(filepath.Join(p.Workspace, "persistent-checkpoints", s.Command.Source.SuspendOperationID+".suspend-intent.json")); e != nil {
			t.Fatal(e)
		}
		m := &PersistentManager{ctx: context.Background(), p: p}
		if _, e := m.Inspect(context.Background(), s.Command.Source.StartOperationID); e == nil {
			t.Fatal("orphan receipt inspected")
		}
		if _, e := m.LookupSuspended(context.Background(), s.Command.Source.StartOperationID); e == nil {
			t.Fatal("orphan receipt reported suspended")
		}
	})
	// Each projection fact that leaves the source unsettled refuses.
	for name, mutate := range map[string]func(*checkpointProjection, SuspendResult){
		"active": func(g *checkpointProjection, _ SuspendResult) { g.active = true },
		"absent": func(g *checkpointProjection, _ SuspendResult) { g.present = false },
		"stop intent": func(g *checkpointProjection, s SuspendResult) {
			g.stops[s.Command.Source.StartOperationID] = checkpointStopIntent{}
		},
		"stopped": func(g *checkpointProjection, s SuspendResult) {
			g.stopped[s.Command.Source.StartOperationID] = PersistentStatus{}
		},
		"two captures": func(g *checkpointProjection, s SuspendResult) { g.suspended[strings.Repeat("f", 32)] = s },
	} {
		t.Run(name, func(t *testing.T) {
			p, s, _, _ := checkpointProjectionFixture(t)
			g, e := readCheckpointSuccessorProjection(context.Background(), p)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := suspendedRuntimeFor(g, s.Command.Source.StartOperationID); e != nil {
				t.Fatal("fixture not suspended", e)
			}
			mutate(&g, s)
			if _, e := suspendedRuntimeFor(g, s.Command.Source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal(e)
			}
		})
	}
	t.Run("live session", func(t *testing.T) {
		p, s, _, _ := checkpointProjectionFixture(t)
		m := &PersistentManager{ctx: context.Background(), p: p, session: &fakePersistent{}}
		if _, e := m.LookupSuspended(context.Background(), s.Command.Source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(e)
		}
	})
}
