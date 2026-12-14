package snapshotpublication

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// synthetic writes a canonical v1 manifest whose root disk consists of one raw
// extent per digest (never materialized) and whose data disk is
// one 1-byte raw extent. Chunk objects are written as small placeholders:
// collection never reads chunk bodies.
func synthetic(t *testing.T, f collectFixture, id, snapshot string, root []string, data string, writeChunks bool) ManifestRef {
	t.Helper()
	// The last root extent is one byte long, so validation hashes at most one
	// full-size zero chunk per manifest.
	rootBytes := int64(len(root)-1)*snapshotexport.ChunkBytes + 1
	spec := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: rootBytes, SHA256: strings.Repeat("3", 64)}, Data: snapshotexport.DiskSpec{Bytes: 1, SHA256: strings.Repeat("4", 64)}}
	m := snapshotexport.Manifest{Version: snapshotexport.Version, Format: snapshotexport.Format, ChunkBytes: snapshotexport.ChunkBytes, ProjectID: "project", SnapshotID: snapshot, SourceManifestSHA256: spec.SourceManifestSHA256}
	m.Root = snapshotexport.Disk{Bytes: spec.Root.Bytes, SHA256: spec.Root.SHA256}
	for i, d := range root {
		length := snapshotexport.ChunkBytes
		if i == len(root)-1 {
			length = 1
		}
		m.Root.Extents = append(m.Root.Extents, snapshotexport.Extent{Role: "root", Offset: int64(i) * snapshotexport.ChunkBytes, Length: length, Encoding: "raw", SHA256: d})
	}
	m.Data = snapshotexport.Disk{Bytes: 1, SHA256: spec.Data.SHA256, Extents: []snapshotexport.Extent{{Role: "data", Length: 1, Encoding: "raw", SHA256: data}}}
	raw, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, manifestKey("project", id), raw)
	if writeChunks {
		for _, d := range append(append([]string{}, root...), data) {
			f.put(t, chunkKey("project", d), []byte("c"))
		}
	}
	return ManifestRef{ID: id, Version: snapshotexport.Version, Source: spec, ManifestSHA256: digest(raw)}
}

func hexID(prefix string, i int) string { return fmt.Sprintf("%s%0*x", prefix, 32-len(prefix), i) }
func hexDigest(prefix string, i int) string {
	return fmt.Sprintf("%s%0*x", prefix, 64-len(prefix), i)
}

// controlPlane imitates the control plane's progress store: it accepts only
// structurally valid progress that follows the last accepted one.
type controlPlane struct {
	t        *testing.T
	sweep    bool
	accepted CollectionProgress
	reports  int
	refuse   func(n int) bool
}

func (c *controlPlane) checkpoint(p CollectionProgress) error {
	c.reports++
	if c.refuse != nil && c.refuse(c.reports) {
		return errInjected
	}
	old := c.accepted
	if old == (CollectionProgress{}) {
		old.Sweep = c.sweep // the control plane's empty progress has the plan's kind
	}
	if !p.ValidFor(c.sweep, "project") || !p.Follows(old) {
		c.t.Fatalf("control plane would refuse progress %+v after %+v", p, c.accepted)
	}
	c.accepted = copyProgress(p)
	return nil
}

func TestCollectResumesFromDurableProgressWithoutRedeletingOrSkipping(t *testing.T) {
	f := newCollectFixture(t)
	var root []string
	for i := 0; i < 200; i++ {
		root = append(root, hexDigest("a", i))
	}
	// The protector shares every tenth chunk with the target.
	var shared []string
	for i := 0; i < 200; i += 10 {
		shared = append(shared, root[i])
	}
	target := synthetic(t, f, collectC, strings.Repeat("5", 32), root, hexDigest("d", 1), true)
	protector := synthetic(t, f, collectD, strings.Repeat("6", 32), shared, hexDigest("d", 2), true)
	plan := CollectionPlan{Target: target, Protectors: []ManifestRef{protector}}
	cp := &controlPlane{t: t}
	deletedOnce := map[string]int{}
	runs := 0
	var report CollectionReport
	for {
		runs++
		if runs > 50 {
			t.Fatal("collection never converged")
		}
		ctx, cancel := context.WithCancel(context.Background())
		r := &recordingRemover{backend: f.backend}
		budget := 17 // each run is cut short after this many deletions
		r.fail = func(string, int) error {
			if budget == 0 {
				cancel()
				return context.Canceled
			}
			budget--
			return nil
		}
		var err error
		report, err = f.engine.CollectRun(ctx, r, plan, CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint, CheckpointEvery: 5})
		cancel()
		for _, key := range r.deleted {
			deletedOnce[key]++
		}
		if err == nil {
			break
		}
		if errors.Is(err, ErrRetained) {
			t.Fatal("retained", err)
		}
	}
	if !report.ManifestDeleted || !report.ManifestAbsenceChecked || report.TargetChunks != 201 || report.RetainedSharedChunks != 20 || report.DeletedChunks != 181 {
		t.Fatalf("report %+v", report)
	}
	for key, n := range deletedOnce {
		if n != 1 {
			t.Fatalf("%s deleted %d times despite final checkpoints", key, n)
		}
	}
	for _, d := range shared {
		if !f.has(chunkKey("project", d)) {
			t.Fatal("shared chunk deleted", d)
		}
	}
	for i, d := range root {
		if i%10 != 0 && f.has(chunkKey("project", d)) {
			t.Fatal("unreferenced chunk skipped", d)
		}
	}
	if f.has(manifestKey("project", collectC)) || !f.has(manifestKey("project", collectD)) {
		t.Fatal("manifest state")
	}
	if runs < 10 {
		t.Fatalf("expected many bounded runs, got %d", runs)
	}
}

func TestCollectRefusesInconsistentProgress(t *testing.T) {
	f := newCollectFixture(t)
	plan := CollectionPlan{Target: f.a, Protectors: []ManifestRef{f.b}}
	cases := map[string]CollectionProgress{
		"cursor at protected key": {ChunkAfter: f.shared, DeletedChunks: 1},
		"count mismatch":          {ChunkAfter: f.onlyA, DeletedChunks: 2},
		"cursor not deletable":    {ChunkAfter: chunkKey("project", strings.Repeat("0", 64)), DeletedChunks: 1},
		"sweep progress":          {Sweep: true, ChunkAfter: f.onlyA, ListedChunks: 1, DeletedChunks: 1, ManifestsSHA256: strings.Repeat("1", 64)},
		"foreign project cursor":  {ChunkAfter: chunkKey("project2", strings.Repeat("0", 64)), DeletedChunks: 1},
	}
	for name, from := range cases {
		t.Run(name, func(t *testing.T) {
			r := &recordingRemover{backend: f.backend}
			if _, err := f.engine.CollectRun(context.Background(), r, plan, CollectionRun{From: from}); !errors.Is(err, ErrRetained) || len(r.deleted) != 0 {
				t.Fatalf("deleted %v err %v", r.deleted, err)
			}
		})
	}
}

func TestCollectStopsWhenCheckpointRefused(t *testing.T) {
	f := newCollectFixture(t)
	var root []string
	for i := 0; i < 20; i++ {
		root = append(root, hexDigest("b", i))
	}
	plan := CollectionPlan{Target: synthetic(t, f, collectC, strings.Repeat("5", 32), root, hexDigest("d", 1), true)}
	cp := &controlPlane{t: t, refuse: func(n int) bool { return n == 2 }}
	r := &recordingRemover{backend: f.backend}
	_, err := f.engine.CollectRun(context.Background(), r, plan, CollectionRun{Checkpoint: cp.checkpoint, CheckpointEvery: 4})
	if !IsCheckpointError(err) || len(r.deleted) != 8 || !f.has(manifestKey("project", collectC)) {
		t.Fatalf("deleted %d err %v", len(r.deleted), err)
	}
}

// sweepFixture builds a project with many chunk keys and many manifests: n
// foreign manifests each referencing one chunk, orphan chunk keys, and keys of
// unknown shape. It returns the plan and the keys that must be deleted.
func sweepFixture(t *testing.T, f collectFixture, manifests, orphans int) (CollectionPlan, map[string]bool, map[string]bool) {
	t.Helper()
	target, unique := partialUpload(t, f)
	deletable := map[string]bool{unique: true}
	kept := map[string]bool{f.shared: true, f.onlyA: true, f.onlyB: true}
	for i := 0; i < manifests; i++ {
		ref := synthetic(t, f, hexID("e", i), strings.Repeat("7", 32), []string{hexDigest("f", i)}, hexDigest("f", i), true)
		kept[chunkKey("project", hexDigest("f", i))] = true
		_ = ref
	}
	for i := 0; i < orphans; i++ {
		key := chunkKey("project", hexDigest("0", i))
		if i%3 == 0 {
			key = "projects/project/chunks/gzip/" + hexDigest("0", i)
		}
		f.put(t, key, []byte("o"))
		deletable[key] = true
	}
	for _, odd := range []string{"projects/project/chunks/raw/notes", "projects/project/chunks/zz"} {
		f.put(t, odd, []byte("x"))
		kept[odd] = true
	}
	return CollectionPlan{Target: target, Protectors: []ManifestRef{f.a, f.b}, Sweep: true}, deletable, kept
}

func TestSweepResumesAcrossRunsWithCursorAndPartialWindows(t *testing.T) {
	f := newCollectFixture(t)
	plan, deletable, kept := sweepFixture(t, f, 40, 300)
	cp := &controlPlane{t: t, sweep: true}
	rng := rand.New(rand.NewSource(7))
	deleted := map[string]int{}
	var report CollectionReport
	runs := 0
	for {
		runs++
		if runs > 400 {
			t.Fatal("sweep never converged")
		}
		ctx, cancel := context.WithCancel(context.Background())
		r := newSweeper(f)
		budget := 3 + rng.Intn(12)
		r.fail = func(string, int) error {
			if budget == 0 {
				cancel()
				return context.Canceled
			}
			budget--
			return nil
		}
		// Some runs also stop while marking.
		reports := cp.reports
		stopMarking := rng.Intn(3) == 0
		checkpoint := func(p CollectionProgress) error {
			err := cp.checkpoint(p)
			if stopMarking && p.Window != nil && !p.Window.MarksComplete && cp.reports > reports+1 {
				cancel()
			}
			return err
		}
		var err error
		report, err = f.engine.CollectRun(ctx, r, plan, CollectionRun{From: cp.accepted, Checkpoint: checkpoint, CheckpointEvery: 8, SweepWindow: 23})
		cancel()
		for _, key := range r.deleted {
			deleted[key]++
		}
		if err == nil {
			break
		}
		if errors.Is(err, ErrRetained) {
			t.Fatal("retained", err)
		}
	}
	for key := range deletable {
		if f.has(key) {
			t.Fatal("skipped", key)
		}
		if deleted[key] != 1 {
			t.Fatalf("%s deleted %d times", key, deleted[key])
		}
	}
	for key := range kept {
		if !f.has(key) {
			t.Fatal("deleted protected or foreign-shaped key", key)
		}
	}
	if len(deleted) != len(deletable) {
		t.Fatalf("deleted %d keys, want %d", len(deleted), len(deletable))
	}
	// 300 orphans + unique + 3 fixture chunks + 40 foreign chunks.
	if report.TargetChunks != 344 || report.DeletedChunks != 301 || report.RetainedSharedChunks != 43 || report.ForeignManifests != 40 || report.ProtectorsRead != 2 || !report.ManifestAbsenceChecked {
		t.Fatalf("report %+v", report)
	}
	if runs < 10 {
		t.Fatalf("expected many bounded runs, got %d", runs)
	}
}

func TestSweepBeyondFormerManifestBoundHonorsEveryManifest(t *testing.T) {
	f := newCollectFixture(t)
	// More manifests than the former 2,048 bound; each protects one chunk that
	// sorts among the orphans, so a missed manifest would delete its chunk.
	plan, deletable, kept := sweepFixture(t, f, 2100, 50)
	cp := &controlPlane{t: t, sweep: true}
	var report CollectionReport
	runs := 0
	for {
		if runs++; runs > 50 {
			t.Fatal("never converged")
		}
		ctx, cancel := context.WithCancel(context.Background())
		// Stop each run after a few marking checkpoints: no single run reads
		// every manifest for a window.
		calls := 0
		checkpoint := func(p CollectionProgress) error {
			err := cp.checkpoint(p)
			if calls++; calls == 4 {
				cancel()
			}
			return err
		}
		var err error
		report, err = f.engine.CollectRun(ctx, newSweeper(f), plan, CollectionRun{From: cp.accepted, Checkpoint: checkpoint, CheckpointEvery: 1600, SweepWindow: 4096})
		cancel()
		if err == nil {
			break
		}
		if errors.Is(err, ErrRetained) {
			t.Fatal(err)
		}
	}
	for key := range deletable {
		if f.has(key) {
			t.Fatal("skipped", key)
		}
	}
	for key := range kept {
		if !f.has(key) {
			t.Fatal("protected key deleted", key)
		}
	}
	if report.ForeignManifests != 2100 || report.DeletedChunks != 51 || runs < 3 {
		t.Fatalf("runs=%d report %+v", runs, report)
	}
}

func TestSweepResumeRefusesChangedListings(t *testing.T) {
	setup := func(t *testing.T) (collectFixture, CollectionPlan, CollectionProgress) {
		f := newCollectFixture(t)
		plan, _, _ := sweepFixture(t, f, 6, 40)
		cp := &controlPlane{t: t, sweep: true}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := newSweeper(f)
		r.fail = func(_ string, n int) error {
			if n == 5 {
				cancel()
				return context.Canceled
			}
			return nil
		}
		if _, err := f.engine.CollectRun(ctx, r, plan, CollectionRun{Checkpoint: cp.checkpoint, CheckpointEvery: 2, SweepWindow: 16}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if cp.accepted.Window == nil || !cp.accepted.Window.MarksComplete || cp.accepted.DeletedChunks == 0 {
			t.Fatalf("fixture did not stop inside a window: %+v", cp.accepted)
		}
		return f, plan, cp.accepted
	}
	cases := map[string]func(t *testing.T, f collectFixture, p *CollectionProgress){
		// A manifest that appears after earlier runs judged keys could
		// reference a judged key: the bound listing changes, so retain.
		"new manifest": func(t *testing.T, f collectFixture, p *CollectionProgress) {
			synthetic(t, f, hexID("9", 1), strings.Repeat("8", 32), []string{hexDigest("0", 39)}, hexDigest("0", 38), false)
		},
		"vanished manifest": func(t *testing.T, f collectFixture, p *CollectionProgress) {
			f.backend.mu.Lock()
			delete(f.backend.objects, manifestKey("project", hexID("e", 2)))
			f.backend.mu.Unlock()
		},
		"marks of another window size": func(t *testing.T, f collectFixture, p *CollectionProgress) {
			p.Window.Marked = base64.StdEncoding.EncodeToString(make([]byte, (p.Window.Keys+15)/8))
		},
		"marked complete before every manifest": func(t *testing.T, f collectFixture, p *CollectionProgress) {
			p.Window.ManifestsApplied = 99
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, plan, from := setup(t)
			from = copyProgress(from)
			mutate(t, f, &from)
			r := newSweeper(f)
			if _, err := f.engine.CollectRun(context.Background(), r, plan, CollectionRun{From: from, SweepWindow: 16}); !errors.Is(err, ErrRetained) || len(r.deleted) != 0 {
				t.Fatalf("deleted %v err %v", r.deleted, err)
			}
		})
	}
}

func TestCollectionProgressValidityAndOrder(t *testing.T) {
	key := func(c string) string { return chunkKey("project", strings.Repeat(c, 64)) }
	marks := func(b ...byte) string { return base64.StdEncoding.EncodeToString(b) }
	window := &SweepWindow{Last: key("5"), Keys: 8, KeysSHA256: strings.Repeat("1", 64), Marked: marks(0x03), ManifestsApplied: 2}
	base := CollectionProgress{Sweep: true, ChunkAfter: key("2"), ListedChunks: 3, DeletedChunks: 2, RetainedSharedChunks: 1, ManifestsSHA256: strings.Repeat("9", 64), Window: window}
	if !base.ValidFor(true, "project") || base.ValidFor(false, "project") || base.ValidFor(true, "project2") {
		t.Fatal("validity by kind and project")
	}
	invalid := map[string]func(p *CollectionProgress){
		"counts":                 func(p *CollectionProgress) { p.ListedChunks = 4 },
		"cursor outside prefix":  func(p *CollectionProgress) { p.ChunkAfter = "projects/project/publications/x" },
		"window before cursor":   func(p *CollectionProgress) { p.Window.Last = key("1") },
		"bitmap length":          func(p *CollectionProgress) { p.Window.Marked = marks(1, 2) },
		"bitmap past keys":       func(p *CollectionProgress) { p.Window.Keys = 1 },
		"missing manifest bind":  func(p *CollectionProgress) { p.ManifestsSHA256 = "" },
		"oversized window":       func(p *CollectionProgress) { p.Window.Keys = MaxSweepWindow + 1 },
		"cursor with nul":        func(p *CollectionProgress) { p.ChunkAfter += "\x00" },
		"negative listed counts": func(p *CollectionProgress) { p.ListedChunks, p.DeletedChunks, p.RetainedSharedChunks = -1, -1, 0 },
	}
	for name, mutate := range invalid {
		p := base
		w := *base.Window
		p.Window = &w
		mutate(&p)
		if p.ValidFor(true, "project") {
			t.Errorf("%s accepted", name)
		}
	}
	ordinary := CollectionProgress{ChunkAfter: key("4"), DeletedChunks: 3}
	if !ordinary.ValidFor(false, "project") || (CollectionProgress{ChunkAfter: key("4")}).ValidFor(false, "project") || (CollectionProgress{ChunkAfter: "projects/project/chunks/raw/notes", DeletedChunks: 1}).ValidFor(false, "project") {
		t.Fatal("ordinary progress validity")
	}
	next := func(mutate func(p *CollectionProgress)) CollectionProgress {
		p := copyProgress(base)
		mutate(&p)
		return p
	}
	follows := map[string]CollectionProgress{
		"more manifests": next(func(p *CollectionProgress) { p.Window.ManifestsApplied = 3; p.Window.Marked = marks(0x07) }),
		"window finished": next(func(p *CollectionProgress) {
			p.ChunkAfter, p.Window = key("5"), nil
			p.ListedChunks, p.RetainedSharedChunks = 11, 9
		}),
		"identical replay": copyProgress(base),
		"window restarted": next(func(p *CollectionProgress) {
			p.Window.KeysSHA256, p.Window.ManifestsApplied, p.Window.Marked = strings.Repeat("3", 64), 0, marks(0)
		}),
	}
	for name, p := range follows {
		if !p.Follows(base) {
			t.Errorf("%s refused", name)
		}
	}
	refused := map[string]CollectionProgress{
		"unmarked key":     next(func(p *CollectionProgress) { p.Window.Marked = marks(0x01) }),
		"fewer manifests":  next(func(p *CollectionProgress) { p.Window.ManifestsApplied = 1 }),
		"cursor backwards": next(func(p *CollectionProgress) { p.ChunkAfter = key("1") }),
		"listing rebound":  next(func(p *CollectionProgress) { p.ManifestsSHA256 = strings.Repeat("8", 64) }),
		"window replaced":  next(func(p *CollectionProgress) { p.Window.KeysSHA256 = strings.Repeat("2", 64) }),
		"rebased unmarked": next(func(p *CollectionProgress) {
			p.ChunkAfter, p.Window.Keys = key("3"), 4
			p.ListedChunks, p.RetainedSharedChunks = 5, 3
		}),
		"window dropped":     next(func(p *CollectionProgress) { p.Window = nil }),
		"skipped past open":  next(func(p *CollectionProgress) { p.ChunkAfter, p.Window = key("4"), nil }),
		"counts without key": next(func(p *CollectionProgress) { p.ListedChunks, p.DeletedChunks = 4, 3 }),
		"kind changed":       {ChunkAfter: key("6"), DeletedChunks: 9},
	}
	for name, p := range refused {
		if p.Follows(base) {
			t.Errorf("%s accepted", name)
		}
	}
	complete := copyProgress(base)
	complete.Window.ManifestsApplied, complete.Window.MarksComplete = 4, true
	changedCount := copyProgress(complete)
	changedCount.Window.ManifestsApplied++
	if changedCount.Follows(complete) {
		t.Fatal("applied count changed after marking completed")
	}
	rebased := copyProgress(complete)
	// Four processed keys, two of them marked (retained); the remainder keeps
	// no marks.
	rebased.ChunkAfter, rebased.Window.Keys, rebased.Window.KeysSHA256, rebased.Window.Marked = key("3"), 4, strings.Repeat("4", 64), marks(0x00)
	rebased.ListedChunks, rebased.DeletedChunks, rebased.RetainedSharedChunks = 7, 4, 3
	if !rebased.ValidFor(true, "project") || !rebased.Follows(complete) {
		t.Fatal("rebased window refused")
	}
	grown := copyProgress(rebased)
	grown.Window.Keys = 9
	if grown.Follows(complete) {
		t.Fatal("rebased window grew")
	}
	// The remainder must keep exactly the marks of its keys: a later run
	// can delete an unmarked remainder key without rereading foreign manifests.
	late := copyProgress(complete)
	late.Window.Marked = marks(0x30) // keys 4 and 5 referenced
	remainder := func(mutate func(p *CollectionProgress)) CollectionProgress {
		p := copyProgress(late)
		p.ChunkAfter, p.Window.Keys, p.Window.KeysSHA256, p.Window.Marked = key("3"), 4, strings.Repeat("4", 64), marks(0x03)
		p.ListedChunks, p.DeletedChunks = 7, 6
		mutate(&p)
		return p
	}
	if p := remainder(func(*CollectionProgress) {}); !p.ValidFor(true, "project") || !p.Follows(late) {
		t.Fatal("remainder with shifted marks refused")
	}
	for name, p := range map[string]CollectionProgress{
		"remainder dropped mark":   remainder(func(p *CollectionProgress) { p.Window.Marked = marks(0x01) }),
		"remainder moved mark":     remainder(func(p *CollectionProgress) { p.Window.Marked = marks(0x06) }),
		"processed marked deleted": remainder(func(p *CollectionProgress) { p.Window.Marked = marks(0x03); p.ChunkAfter, p.Window.Keys = key("4"), 2 }),
		"processed more than left": remainder(func(p *CollectionProgress) { p.ListedChunks, p.DeletedChunks = 8, 7 }),
	} {
		if p.ValidFor(true, "project") && p.Follows(late) {
			t.Errorf("%s accepted", name)
		}
	}
	// A cursor move never brings a window with it: a new window is recorded
	// first at the cursor where it starts.
	finished := copyProgress(complete)
	finished.ChunkAfter, finished.Window = key("5"), nil
	finished.ListedChunks, finished.DeletedChunks, finished.RetainedSharedChunks = 11, 8, 3
	jumped := copyProgress(finished)
	jumped.ChunkAfter, jumped.Window = key("6"), &SweepWindow{Last: key("8"), Keys: 3, KeysSHA256: strings.Repeat("5", 64), Marked: marks(0x00), ManifestsApplied: 4, MarksComplete: true}
	if !finished.Follows(complete) || !jumped.ValidFor(true, "project") || jumped.Follows(finished) || jumped.Follows(complete) {
		t.Fatal("cursor move with a window")
	}
	if (CollectionProgress{ChunkAfter: key("3"), DeletedChunks: 2}).Follows(ordinary) || !(CollectionProgress{ChunkAfter: key("5"), DeletedChunks: 4}).Follows(ordinary) {
		t.Fatal("ordinary order")
	}
	if keysDigest([]string{"a", "b"}) == keysDigest([]string{"ab"}) || keysDigest([]string{"1:a"}) == keysDigest([]string{"a", ""}) {
		t.Fatal("listing digest is ambiguous")
	}
}

// A recorded window whose listing changed (here: progress restored from an
// older control-plane backup after more keys of that window were deleted) is
// judged again from the cursor rather than trusted: its marks describe other
// keys.
func TestSweepRejudgesAWindowWhoseListingChanged(t *testing.T) {
	f := newCollectFixture(t)
	plan, deletable, kept := sweepFixture(t, f, 6, 40)
	var history []CollectionProgress
	cp := &controlPlane{t: t, sweep: true}
	record := func(p CollectionProgress) error {
		if err := cp.checkpoint(p); err != nil {
			return err
		}
		history = append(history, copyProgress(p))
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := newSweeper(f)
	r.fail = func(_ string, n int) error {
		if n == 7 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if _, err := f.engine.CollectRun(ctx, r, plan, CollectionRun{Checkpoint: record, CheckpointEvery: 2, SweepWindow: 16}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cancel()
	var stale CollectionProgress
	for _, p := range history {
		if p.Window != nil && p.Window.MarksComplete && p.DeletedChunks > 0 {
			stale = p // the first rebased window: later deletions removed some of its keys
			break
		}
	}
	if stale.Window == nil || stale.DeletedChunks >= 7 {
		t.Fatalf("no stale window in %+v", history)
	}
	restored := &controlPlane{t: t, sweep: true, accepted: stale}
	report, err := f.engine.CollectRun(context.Background(), newSweeper(f), plan, CollectionRun{From: stale, Checkpoint: restored.checkpoint, SweepWindow: 16})
	if err != nil {
		t.Fatal(err)
	}
	for key := range deletable {
		if f.has(key) {
			t.Fatal("skipped", key)
		}
	}
	for key := range kept {
		if !f.has(key) {
			t.Fatal("protected key deleted", key)
		}
	}
	// Deletions after the stale checkpoint are no longer listed or counted.
	if report.DeletedChunks != 41-(7-stale.DeletedChunks) {
		t.Fatalf("report %+v stale %+v", report, stale)
	}
}
