package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// The first delete really happened. The retry has only the prior checkpoint
// and must discover that its saved window no longer describes the listing.
type lostDeleteReply struct{ *listingRemover }

func (r lostDeleteReply) Delete(ctx context.Context, key string) error {
	if err := r.listingRemover.Delete(ctx, key); err != nil {
		return err
	}
	return errInjected
}

// A source read can drift between attempts, after the root was uploaded.
// The changed data chunk may be stored before the whole-disk digest fails.
// Recover the original publication, then sweep debris from this failure and
// a canceled sibling under one simulated project fence, without source access.
func TestOfflineRestoreAfterChangedSourceAndInterruptedSweep(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			ctx := t.Context()
			root := bytes.Repeat([]byte("root"), 1024)
			data := append(make([]byte, snapshotexport.ChunkBytes), bytes.Repeat([]byte("data"), 1024)...)
			keep := ManifestRef{ID: collectA, Version: version, Source: collectSource(collectD, root, data)}
			b := newMemoryBackend()
			publish := func(ref ManifestRef) (string, error) {
				e, err := New(b)
				if err != nil {
					t.Fatal(err)
				}
				r, d := bytes.NewReader(root), bytes.NewReader(data)
				if version == snapshotexport.Version {
					p, err := e.Publish(ctx, ref.Source, ref.ID, r, d)
					return p.ManifestSHA256, err
				}
				p, err := e.PublishV2(ctx, ref.Source, ref.ID, snapshotexport.EncoderProfileV2, r, d)
				return p.ManifestSHA256, err
			}
			refuse := func(ref ManifestRef, want error) {
				t.Helper()
				pin, err := publish(ref)
				if !errors.Is(err, want) || pin != "" || b.objects[manifestKey(ref.Source.ProjectID, ref.ID)] != nil {
					t.Fatalf("unexpected publication after failure: pin %q, err %v", pin, err)
				}
			}
			b.fault = func(_ string, after bool) error {
				if !after && len(b.puts) == 2 {
					return errInjected
				}
				return nil
			}
			refuse(keep, errInjected)
			b.fault = nil
			if len(b.objects) != 1 || len(b.puts) != 2 {
				t.Fatal("expected only the root chunk")
			}
			shared, expected := b.puts[0], b.puts[1]
			if version == snapshotexport.VersionV2 && !strings.Contains(expected, "/chunks/gzip/") {
				t.Fatal("missing compressed fixture")
			}
			data[len(data)-1] ^= 1
			refuse(keep, snapshotexport.ErrIntegrity)
			if len(b.puts) != 3 || len(b.objects) != 2 {
				t.Fatal("drift must leave one orphan and no manifest PUT")
			}
			drift := b.puts[2]
			data[len(data)-1] ^= 1
			pin, err := publish(keep)
			if err != nil || pin == "" || len(b.puts) != 5 || b.puts[3] != expected || b.puts[4] != manifestKey("project", keep.ID) {
				t.Fatalf("exact replay: %v %v", b.puts, err)
			}
			keep.ManifestSHA256 = pin
			// Simulate cancellation after the sibling's unique data PUT. Its root
			// shares the same immutable object as the publication being retained.
			data[len(data)-1] ^= 2
			target := ManifestRef{ID: collectB, Version: version, Source: collectSource(collectE, root, data)}
			b.fault = func(key string, after bool) error {
				if !after && key == manifestKey("project", target.ID) {
					return errInjected
				}
				return nil
			}
			refuse(target, errInjected)
			if len(b.objects) != 5 || len(b.puts) != 7 || b.puts[6] != manifestKey("project", target.ID) {
				t.Fatal("unexpected sibling staging set")
			}
			orphans := []string{drift, b.puts[5]}
			slices.Sort(orphans)
			replica := newMemoryBackend()
			for key, raw := range b.objects {
				replica.objects[key] = bytes.Clone(raw)
			}
			clear(root)
			clear(data)
			clear(b.objects)

			restore := func() {
				t.Helper()
				e, err := New(replica)
				if err != nil {
					t.Fatal(err)
				}
				// Poison scratch so a skipped zero extent cannot pass.
				r := memoryOutput(bytes.Repeat([]byte{0xff}, int(keep.Source.Root.Bytes)))
				d := memoryOutput(bytes.Repeat([]byte{0xff}, int(keep.Source.Data.Bytes)))
				p, err := e.RestoreVersionedPinnedToScratch(ctx, keep.Source, keep.ID, version, pin, r, d)
				if err != nil || p.ManifestSHA256 != pin || p.Version != version || p.ID != keep.ID || digest(r) != keep.Source.Root.SHA256 || digest(d) != keep.Source.Data.SHA256 || len(replica.puts) != 0 {
					t.Fatal("surviving publication did not restore exactly", err)
				}
			}
			plan := CollectionPlan{Sweep: true, Target: target, Protectors: []ManifestRef{keep}}
			cp := &controlPlane{t: t, sweep: true}
			remover := newSweeper(collectFixture{backend: replica})
			e, _ := New(replica)
			_, err = e.CollectRun(ctx, lostDeleteReply{remover}, plan, CollectionRun{Checkpoint: cp.checkpoint})
			if !errors.Is(err, errInjected) || !slices.Equal(remover.deleted, orphans[:1]) || cp.accepted.Window == nil || !cp.accepted.Window.MarksComplete || cp.accepted.DeletedChunks != 0 {
				t.Fatalf("lost deletion reply: %v %+v %v", remover.deleted, cp.accepted, err)
			}
			restore()
			// A substituted protector must block further cleanup, even with a
			// completed mark bitmap saved before the first deletion.
			key := manifestKey(keep.Source.ProjectID, keep.ID)
			original := replica.objects[key]
			replica.objects[key] = []byte("corrupt")
			e, _ = New(replica)
			_, err = e.CollectRun(ctx, remover, plan, CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint})
			if !errors.Is(err, ErrRetained) || !slices.Equal(remover.deleted, orphans[:1]) {
				t.Fatal("resumed deletion without an intact protector", remover.deleted, err)
			}
			replica.objects[key] = original
			e, _ = New(replica)
			report, err := e.CollectRun(ctx, remover, plan, CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint})
			// The unacknowledged first deletion is absent from both progress and the
			// new listing. Only the remaining orphan is counted by the resumed run.
			if err != nil || !report.ManifestAbsenceChecked || report.DeletedChunks != 1 || report.RetainedSharedChunks != 2 || !slices.Equal(remover.deleted, orphans) ||
				len(replica.objects) != 3 || replica.objects[shared] == nil || replica.objects[expected] == nil {
				t.Fatalf("resumed sweep: %v %+v %v", remover.deleted, report, err)
			}
			restore()
		})
	}
}
