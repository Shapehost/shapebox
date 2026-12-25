package machines

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// maximalCollection builds the largest plan the control plane can hand out:
// MaxCollectionProtectors protectors whose every field has its maximum length.
func maximalCollection(t *testing.T, sweep bool) PublicationCollection {
	t.Helper()
	project := strings.Repeat("p", 128)
	ref := func(i int, pinned bool) snapshotpublication.ManifestRef {
		r := snapshotpublication.ManifestRef{ID: fmt.Sprintf("%032x", i+1), Version: snapshotexport.VersionV2, Source: snapshotexport.SourceSpec{ProjectID: project, SnapshotID: fmt.Sprintf("%032x", i+1), SourceManifestSHA256: strings.Repeat("a", 64), Root: snapshotexport.DiskSpec{Bytes: 1 << 39, SHA256: strings.Repeat("b", 64)}, Data: snapshotexport.DiskSpec{Bytes: 1<<40 - 1<<39, SHA256: strings.Repeat("c", 64)}}}
		if pinned {
			r.ManifestSHA256 = strings.Repeat("d", 64)
		}
		return r
	}
	target := ref(0, !sweep)
	var protectors []snapshotpublication.ManifestRef
	for i := 1; i <= snapshotpublication.MaxCollectionProtectors; i++ {
		protectors = append(protectors, ref(i, true))
	}
	plan := snapshotpublication.CollectionPlan{Target: target, Protectors: protectors, Sweep: sweep}
	c := PublicationCollection{PublicationID: target.ID, TombstoneOperationID: strings.Repeat("e", 32), ProjectID: project, NodeID: strings.Repeat("n", 128), Backend: PublicationBackend{ID: strings.Repeat("b", 128), ConfigSHA256: strings.Repeat("f", 64), Scope: "independent_unqualified"}, Plan: plan, PlanSHA256: planDigest(plan)}
	if !c.Valid() {
		t.Fatal("maximal fixture invalid")
	}
	return c
}

// maximalProgress is the largest sweep progress: a full window bitmap and
// cursor keys of the maximum length made of characters JSON escapes.
func maximalProgress(project string) snapshotpublication.CollectionProgress {
	prefix := "projects/" + project + "/chunks/"
	key := func(c string) string { return prefix + strings.Repeat(c, 1024-len(prefix)) }
	marks := make([]byte, snapshotpublication.MaxSweepWindow/8)
	for i := range marks {
		marks[i] = 0xff
	}
	return snapshotpublication.CollectionProgress{Sweep: true, ChunkAfter: key("<"), ListedChunks: snapshotpublication.MaxCollectionCount, DeletedChunks: snapshotpublication.MaxCollectionCount / 2, RetainedSharedChunks: snapshotpublication.MaxCollectionCount / 2, ManifestsSHA256: strings.Repeat("1", 64), Window: &snapshotpublication.SweepWindow{Last: key(">"), Keys: snapshotpublication.MaxSweepWindow, KeysSHA256: strings.Repeat("2", 64), Marked: base64.StdEncoding.EncodeToString(marks), ManifestsApplied: snapshotpublication.MaxSweepManifests, MarksComplete: true}}
}

func TestPublicationCollectionPagesFitTheNodeBound(t *testing.T) {
	for _, sweep := range []bool{false, true} {
		c := maximalCollection(t, sweep)
		whole, _ := json.Marshal(map[string]any{"collection": c})
		if len(whole) <= 65536 {
			t.Fatalf("maximal plan fits one response (%d bytes); the bound is not exercised", len(whole))
		}
		var progress *snapshotpublication.CollectionProgress
		if sweep {
			p := maximalProgress(c.ProjectID)
			if !p.ValidFor(true, c.ProjectID) {
				t.Fatal("maximal progress invalid")
			}
			progress = &p
			report, _ := json.Marshal(PublicationCollectionProgressReport{PublicationID: c.PublicationID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Attempt: 1000000, Progress: p})
			if len(report) > 32768 {
				t.Fatalf("maximal progress report is %d bytes", len(report))
			}
		}
		pages := PublicationCollectionPages(c, 1000000, progress)
		if len(pages) < 2 || len(pages) > MaxPublicationCollectionPages {
			t.Fatalf("pages=%d", len(pages))
		}
		for i, page := range pages {
			raw, _ := json.Marshal(map[string]any{"collection_page": page})
			if len(raw) > 60<<10 {
				t.Fatalf("page %d is %d bytes", i, len(raw))
			}
		}
		run, e := AssemblePublicationCollection(pages)
		if e != nil || run.Attempt != 1000000 || run.Collection.PlanSHA256 != c.PlanSHA256 || len(run.Collection.Plan.Protectors) != len(c.Plan.Protectors) {
			t.Fatal("round trip", e)
		}
		if sweep && run.Progress.Window == nil {
			t.Fatal("progress lost")
		}
	}
}

func TestAssemblePublicationCollectionRefusesAnyDiscontinuity(t *testing.T) {
	c := maximalCollection(t, false)
	pages := PublicationCollectionPages(c, 3, nil)
	if len(pages) < 3 {
		t.Fatal("fixture too small")
	}
	clone := func() []PublicationCollectionPage {
		out := make([]PublicationCollectionPage, len(pages))
		for i, p := range pages {
			p.Protectors = append([]snapshotpublication.ManifestRef(nil), p.Protectors...)
			out[i] = p
		}
		return out
	}
	cases := map[string]func(p []PublicationCollectionPage) []PublicationCollectionPage{
		"missing last page":   func(p []PublicationCollectionPage) []PublicationCollectionPage { return p[:len(p)-1] },
		"missing middle page": func(p []PublicationCollectionPage) []PublicationCollectionPage { return append(p[:1], p[2:]...) },
		"duplicated page":     func(p []PublicationCollectionPage) []PublicationCollectionPage { p[2] = p[1]; return p },
		"swapped pages":       func(p []PublicationCollectionPage) []PublicationCollectionPage { p[1], p[2] = p[2], p[1]; return p },
		"other attempt":       func(p []PublicationCollectionPage) []PublicationCollectionPage { p[1].Attempt = 4; return p },
		"other plan digest": func(p []PublicationCollectionPage) []PublicationCollectionPage {
			p[1].PlanSHA256 = strings.Repeat("0", 64)
			return p
		},
		"forged digest overall": func(p []PublicationCollectionPage) []PublicationCollectionPage {
			p[1].Protectors[0].ManifestSHA256 = strings.Repeat("9", 64)
			return p
		},
		"empty first page with intact plan": func(p []PublicationCollectionPage) []PublicationCollectionPage {
			p[1].Protectors = append(p[0].Protectors, p[1].Protectors...)
			p[1].Offset = 0
			p[0].Protectors = nil
			return p
		},
		"empty later page": func(p []PublicationCollectionPage) []PublicationCollectionPage {
			p[len(p)-1].Protectors = nil
			return p
		},
		"other collector": func(p []PublicationCollectionPage) []PublicationCollectionPage { p[1].NodeID = "other"; return p },
		"invalid progress": func(p []PublicationCollectionPage) []PublicationCollectionPage {
			p[0].Progress = &snapshotpublication.CollectionProgress{Sweep: true}
			return p
		},
		"protector surplus": func(p []PublicationCollectionPage) []PublicationCollectionPage { p[0].ProtectorCount--; return p },
	}
	for name, mutate := range cases {
		if _, e := AssemblePublicationCollection(mutate(clone())); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, e := AssemblePublicationCollection(clone()); e != nil {
		t.Fatal(e)
	}
}

func TestReadPublicationCollectionStopsAtInvalidPage(t *testing.T) {
	c := maximalCollection(t, false)
	pages := PublicationCollectionPages(c, 3, nil)
	if len(pages) < 3 {
		t.Fatal("fixture too small")
	}
	for name, mutate := range map[string]func(*PublicationCollectionPage){
		"empty first":          func(p *PublicationCollectionPage) { p.Protectors = nil },
		"impossible remainder": func(p *PublicationCollectionPage) { p.ProtectorCount = len(p.Protectors) + 1 },
		"wrong target":         func(p *PublicationCollectionPage) { p.Target.ID = p.TombstoneOperationID },
		"bad progress":         func(p *PublicationCollectionPage) { p.Progress = &snapshotpublication.CollectionProgress{Sweep: true} },
	} {
		t.Run(name, func(t *testing.T) {
			first := pages[0]
			mutate(&first)
			_, err := ReadPublicationCollection(first, func(i int) (PublicationCollectionPage, error) {
				t.Fatalf("requested page %d after invalid first page", i)
				return PublicationCollectionPage{}, nil
			})
			if err != ErrInvalid {
				t.Fatal("invalid first page accepted", err)
			}
		})
	}
	t.Run("duplicate across pages", func(t *testing.T) {
		three := c
		three.Plan.Protectors = three.Plan.Protectors[:3]
		three.PlanSHA256 = planDigest(three.Plan)
		starts := []int{0, 1, 2}
		first := collectionPage(three, 3, starts, 0, nil)
		requests := 0
		_, err := ReadPublicationCollection(first, func(i int) (PublicationCollectionPage, error) {
			requests++
			if i != 1 {
				t.Fatalf("requested page %d after duplicate protector", i)
			}
			second := collectionPage(three, 3, starts, i, nil)
			second.Protectors[0].ID = first.Protectors[0].ID
			return second, nil
		})
		if err != ErrInvalid || requests != 1 {
			t.Fatal("expected refusal on the second page", requests, err)
		}
	})
	c.Plan.Protectors = []snapshotpublication.ManifestRef{}
	c.PlanSHA256 = planDigest(c.Plan)
	first := PublicationCollectionPages(c, 1, nil)[0]
	if run, err := ReadPublicationCollection(first, nil); err != nil || run.Collection.PlanSHA256 != c.PlanSHA256 {
		t.Fatal("unprotected single page rejected", err)
	}
}

func TestCollectionCompletionMustAccountForRecordedProgress(t *testing.T) {
	sweep := snapshotpublication.CollectionProgress{Sweep: true, ChunkAfter: "projects/p/chunks/raw/x", ListedChunks: 10, DeletedChunks: 6, RetainedSharedChunks: 4, ManifestsSHA256: strings.Repeat("1", 64)}
	ok := PublicationCollectionResult{Report: snapshotpublication.CollectionReport{Sweep: true, TargetChunks: 12, DeletedChunks: 7, RetainedSharedChunks: 5}}
	if !ok.consistentWithProgress(sweep) {
		t.Fatal("consistent sweep refused")
	}
	short := ok
	short.Report.DeletedChunks = 5
	if short.consistentWithProgress(sweep) {
		t.Fatal("sweep completion below recorded deletions accepted")
	}
	ordinary := snapshotpublication.CollectionProgress{ChunkAfter: "projects/p/chunks/raw/x", DeletedChunks: 9}
	if (PublicationCollectionResult{Report: snapshotpublication.CollectionReport{DeletedChunks: 3}}).consistentWithProgress(ordinary) {
		t.Fatal("ordinary completion below recorded deletions accepted")
	}
	// A manifest already absent means an earlier run finished; its counts are gone.
	if !(PublicationCollectionResult{Report: snapshotpublication.CollectionReport{ManifestAbsentBefore: true}}).consistentWithProgress(ordinary) {
		t.Fatal("replayed completion refused")
	}
}
