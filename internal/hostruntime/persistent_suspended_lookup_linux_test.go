//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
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
		// The capture consumed by a settled transition, or resumed, is not current.
		"transition consumed": func(g *checkpointProjection, _ SuspendResult) {
			if g.transitionOwners == nil {
				g.transitionOwners = map[string]checkpoint.TransitionOwnership{}
			}
			for k := range g.suspended {
				g.transitionOwners[k] = checkpoint.TransitionOwnership{}
			}
		},
		"resumed owner": func(g *checkpointProjection, _ SuspendResult) {
			for k := range g.suspended {
				o := g.owners[k]
				o.Resume = &checkpoint.ResumeIdentity{}
				g.owners[k] = o
			}
		},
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
	// A retained session that is not exactly the exited suspended source.
	for name, mutate := range map[string]func(*PersistentStatus){
		"running":         func(a *PersistentStatus) { a.State = "running" },
		"other operation": func(a *PersistentStatus) { a.OperationID = strings.Repeat("c", 32) },
		"other command":   func(a *PersistentStatus) { a.CommandSHA256 = strings.Repeat("e", 64) },
	} {
		t.Run("retained session "+name, func(t *testing.T) {
			p, s, _, _ := checkpointProjectionFixture(t)
			source := s.Command.Source
			active := PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}
			mutate(&active)
			m := &PersistentManager{ctx: context.Background(), p: p, session: &fakePersistent{}, active: active}
			if _, e := m.LookupSuspended(context.Background(), source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal(e)
			}
		})
	}
	// The retained source session does not hide a later resume claim.
	t.Run("retained session resume claimed", func(t *testing.T) {
		p, s, r, put := checkpointProjectionFixture(t)
		identity := r.ResumeIdentity()
		put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &s.SourceExit, Resume: &identity})
		source := s.Command.Source
		m := &PersistentManager{ctx: context.Background(), p: p, session: &fakePersistent{}, active: PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}}
		if _, e := m.LookupSuspended(context.Background(), source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(e)
		}
	})
}

// The helper that performed the suspend keeps the exited source session with
// state "suspended" (Suspend, persistent_checkpoint_manager.go) until it shuts
// down. That is the same settled source, so the lookup names it too.
func TestLookupSuspendedNamesRetainedSuspendedSession(t *testing.T) {
	p, s, _, _ := checkpointProjectionFixture(t)
	source := s.Command.Source
	b := &exitedSourceSession{}
	m := &PersistentManager{ctx: context.Background(), p: p, session: b, active: PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}}
	// The helper route consults LookupSuspended only after this answer.
	if _, e := m.Inspect(context.Background(), source.StartOperationID); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("inspect of the retained suspended source changed", e)
	}
	got, e := m.LookupSuspended(context.Background(), source.StartOperationID)
	want := SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, SuspendOperationID: source.SuspendOperationID, CheckpointID: s.Command.CheckpointID}
	if e != nil || got != want {
		t.Fatalf("%+v %v", got, e)
	}
	if b.stops != 0 || b.inspects != 1 || m.session != b || m.active.State != "suspended" {
		t.Fatal("lookup changed the retained session")
	}
	if _, e := m.LookupSuspended(context.Background(), source.SuspendOperationID); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
}

// exitedSourceSession is the stopped source session Suspend leaves behind:
// persistentSession.Inspect answers recovery required once stopped.
type exitedSourceSession struct{ stops, inspects int }

func (s *exitedSourceSession) Inspect(context.Context) (Evidence, error) {
	s.inspects++
	return Evidence{}, ErrRecoveryRequired
}
func (s *exitedSourceSession) Stop() error { s.stops++; return nil }
