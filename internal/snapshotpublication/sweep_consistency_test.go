package snapshotpublication

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
)

// A successful but incomplete LIST must not override a planned protector
// that still exists when addressed by its exact key.
type omittedManifestLister struct {
	*listingRemover
	omit string
}

func (l omittedManifestLister) List(ctx context.Context, prefix, after string, limit int) ([]string, bool, error) {
	keys, more, err := l.listingRemover.List(ctx, prefix, after, limit)
	return slices.DeleteFunc(keys, func(k string) bool { return k == l.omit }), more, err
}

func TestSweepRequiresConsistentManifestPresence(t *testing.T) {
	for _, name := range []string{"target hidden on read", "target missing from list", "unpinned protector missing from list", "unlisted protector read failure", "unpinned protector genuinely absent"} {
		t.Run(name, func(t *testing.T) {
			f := newCollectFixture(t)
			target := f.a
			target.ManifestSHA256 = ""
			plan := CollectionPlan{Sweep: true, Target: target, Protectors: []ManifestRef{f.b}}
			r := omittedManifestLister{listingRemover: newSweeper(f)}
			want := ErrConflict
			switch name {
			case "target hidden on read":
				hideOnOpen(f, manifestKey("project", collectA))
			case "target missing from list":
				r.omit = manifestKey("project", collectA)
			case "unpinned protector missing from list":
				plan.Protectors[0].ManifestSHA256 = ""
				r.omit = manifestKey("project", collectB)
			case "unlisted protector read failure":
				plan.Protectors[0].ManifestSHA256 = ""
				r.omit = manifestKey("project", collectB)
				hideOnOpen(f, "")
				open := f.backend.openHook
				f.backend.openHook = func(k string) (io.ReadCloser, error) {
					if k == r.omit {
						return nil, errInjected
					}
					return open(k)
				}
				want = errInjected
			case "unpinned protector genuinely absent":
				absent := f.a
				absent.ID = collectC
				absent.ManifestSHA256 = ""
				plan.Protectors = append(plan.Protectors, absent)
			}
			cp := &controlPlane{t: t, sweep: true}
			report, err := f.engine.CollectRun(t.Context(), r, plan, CollectionRun{Checkpoint: cp.checkpoint})
			if name == "unpinned protector genuinely absent" {
				if err != nil || report.ProtectorsAbsent != 1 || !report.ManifestAbsenceChecked || !f.has(f.shared) || !f.has(f.onlyB) {
					t.Fatal(report, err)
				}
				return
			}
			if !errors.Is(err, ErrRetained) || !errors.Is(err, want) || len(r.deleted) != 0 || !cp.accepted.Empty() || report.ManifestAbsenceChecked || !f.has(f.shared) || !f.has(f.onlyB) {
				t.Fatalf("inconsistent manifest observation: deleted %v, progress %+v, report %+v, err %v", r.deleted, cp.accepted, report, err)
			}
		})
	}
}

func TestSweepFinalResumeRechecksPlan(t *testing.T) {
	f := newCollectFixture(t)
	target := f.a
	target.ManifestSHA256 = ""
	plan := CollectionPlan{Sweep: true, Target: target, Protectors: []ManifestRef{f.b}}
	cp := &controlPlane{t: t, sweep: true}
	first := newSweeper(f)
	key := manifestKey("project", collectA)
	first.fail = func(k string, _ int) error {
		if k == key {
			return errInjected
		}
		return nil
	}
	_, err := f.engine.CollectRun(t.Context(), first, plan, CollectionRun{Checkpoint: cp.checkpoint})
	if !errors.Is(err, errInjected) || cp.accepted.Window != nil || cp.accepted.ListedChunks != 3 || !f.has(key) {
		t.Fatal(cp.accepted, err)
	}
	protector := manifestKey("project", collectB)
	original := f.backend.objects[protector]
	f.put(t, protector, []byte("replacement"))
	resumed := newSweeper(f)
	run := CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint}
	report, err := f.engine.CollectRun(t.Context(), resumed, plan, run)
	if !errors.Is(err, ErrRetained) || len(resumed.deleted) != 0 || !f.has(key) || report.ManifestAbsenceChecked {
		t.Fatal(report, err)
	}
	f.put(t, protector, original)
	report, err = f.engine.CollectRun(t.Context(), resumed, plan, run)
	if err != nil || !report.ManifestAbsenceChecked || !slices.Equal(resumed.deleted, []string{key}) || !f.has(f.shared) || !f.has(f.onlyB) {
		t.Fatal(report, err)
	}
}
