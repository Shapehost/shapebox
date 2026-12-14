package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func releaseFixture(t *testing.T) (*Store, string, Manifest, RelinquishedCollectionAuthority) {
	t.Helper()
	s, root, m, _ := exportFixture(t)
	r := relinquishRequest(m)
	o, err := s.Relinquish(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	a := releaseAuthority(o)
	if !a.ValidFor(m, o) {
		t.Fatal("invalid fixture")
	}
	return s, root, m, a
}

func releaseAuthority(o Ownership) RelinquishedCollectionAuthority {
	r := o.Relinquishment
	return RelinquishedCollectionAuthority{
		OperationID: strings.Repeat("e", 32), ReleaseCommandSHA256: strings.Repeat("8", 64), SourceFenceSHA256: strings.Repeat("9", 64),
		RelinquishOperationID: r.OperationID, OwnershipSHA256: OwnershipSHA256(o), ManifestSHA256: r.ManifestSHA256, DurableManifestSHA256: r.DurableManifestSHA256,
	}

}

func TestCollectRelinquishedReplay(t *testing.T) {
	s, root, m, a := releaseFixture(t)
	id := m.CheckpointID
	ctx := t.Context()
	refuse := func(b RelinquishedCollectionAuthority) {
		t.Helper()
		if r, err := s.CollectRelinquished(ctx, id, b); err == nil || !reflect.DeepEqual(r, RelinquishedCollectionReceipt{}) {
			t.Fatal("release accepted", err)
		}
	}
	if _, err := s.CollectRelinquished(ReadOnlyContext(ctx), id, a); err == nil {
		t.Fatal("read only")
	}
	for _, edit := range []func(*RelinquishedCollectionAuthority){
		func(b *RelinquishedCollectionAuthority) { b.OperationID = b.RelinquishOperationID },
		func(b *RelinquishedCollectionAuthority) { b.SourceFenceSHA256 = "" },
		func(b *RelinquishedCollectionAuthority) { b.ReleaseCommandSHA256 = relinquishRequest(m).CommandSHA256 },
		func(b *RelinquishedCollectionAuthority) { b.OwnershipSHA256 = b.ManifestSHA256 },
		func(b *RelinquishedCollectionAuthority) { b.RelinquishOperationID = b.OperationID },
		func(b *RelinquishedCollectionAuthority) { b.ManifestSHA256 = b.DurableManifestSHA256 },
		func(b *RelinquishedCollectionAuthority) { b.DurableManifestSHA256 = b.ManifestSHA256 },
	} {
		b := a
		edit(&b)
		refuse(b)
	}
	if _, found, err := s.LookupRelinquishedCollection(ctx, id, a); err != nil || found {
		t.Fatal("lookup started collection", err)
	}
	if _, err := os.Stat(filepath.Join(root, id+".collection-intent.json")); !os.IsNotExist(err) {
		t.Fatal("premature intent", err)
	}
	checkConflicts := func() {
		t.Helper()
		for _, edit := range []func(*RelinquishedCollectionAuthority){
			func(b *RelinquishedCollectionAuthority) { b.OperationID = strings.Repeat("f", 32) },
			func(b *RelinquishedCollectionAuthority) { b.SourceFenceSHA256 = strings.Repeat("a", 64) },
			func(b *RelinquishedCollectionAuthority) { b.ReleaseCommandSHA256 = strings.Repeat("b", 64) },
		} {
			b := a
			edit(&b)
			refuse(b)
		}
		if _, err := s.Collect(ctx, id, a.ManifestSHA256); err == nil {
			t.Fatal("generic collection")
		}
		if _, err := s.CollectTransition(ctx, id, a.ManifestSHA256, a.OwnershipSHA256); err == nil {
			t.Fatal("transition collection")
		}
		if _, err := s.Relinquish(ctx, relinquishRequest(m)); err == nil {
			t.Fatal("replayed relinquishment")
		}
	}
	stops := []string{"intent-durable"}
	for _, name := range collectionNames {
		stops = append(stops, "after-unlink-"+name)
	}
	stops = append(stops, "before-rmdir", "directory-absent")
	for _, stop := range stops {
		fault := errors.New(stop)
		r, err := s.collectRelinquished(ctx, id, a, func(name string) error {
			if name == stop {
				return fault
			}
			return nil
		})
		if !errors.Is(err, fault) || !reflect.DeepEqual(r, RelinquishedCollectionReceipt{}) {
			t.Fatal(stop, err)
		}
		if _, found, err := s.LookupRelinquishedCollection(ctx, id, a); err != nil || found {
			t.Fatal("intent became a receipt", err)
		}
		checkConflicts()
	}
	r, err := s.CollectRelinquished(ctx, id, a)
	if err != nil || !r.Valid() || r.Authority != a {
		t.Fatal("completion", err)
	}
	checkConflicts()
	lookup, found, err := s.LookupRelinquishedCollection(ctx, id, a)
	if err != nil || !found || !reflect.DeepEqual(r, lookup) {
		t.Fatal("receipt lookup", err)
	}
	again, err := s.CollectRelinquished(ctx, id, a)
	if err != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("receipt replay", err)
	}
	if err = os.Remove(filepath.Join(root, id+".collection-intent.json")); err != nil {
		t.Fatal(err)
	}
	refuse(a)
}

func TestCollectRelinquishedChangedSurvivor(t *testing.T) {
	s, root, m, a := releaseFixture(t)
	stop := errors.New("stop")
	_, err := s.collectRelinquished(t.Context(), m.CheckpointID, a, func(string) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	dir := filepath.Join(root, m.CheckpointID)
	f, err := os.OpenFile(filepath.Join(dir, StateFileName), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("!"), 0)
	if e := f.Close(); err != nil || e != nil {
		t.Fatal(err, e)
	}
	if _, err = s.CollectRelinquished(t.Context(), m.CheckpointID, a); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("modified file accepted", err)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 5 {
		t.Fatal("partial deletion", err)
	}
}

func TestCollectRelinquishedLostCommit(t *testing.T) {
	s, _, m, a := releaseFixture(t)
	for _, label := range []string{"metadata-root:" + m.CheckpointID + ".collection-intent.json", "metadata-root:" + m.CheckpointID + ".collected.json", "collect-replay-root"} {
		func() {
			defer func() { durableHook = nil }()
			durableHook = func(op durableOp) error {
				if op.Label == label && op.Done {
					return unix.EIO
				}
				return nil
			}
			if got, err := s.CollectRelinquished(t.Context(), m.CheckpointID, a); !errors.Is(err, unix.EIO) || !reflect.DeepEqual(got, RelinquishedCollectionReceipt{}) {
				t.Fatal(label, err)
			}
		}()
	}
	if got, err := s.CollectRelinquished(t.Context(), m.CheckpointID, a); err != nil || !got.Valid() {
		t.Fatal("missing durable replay", err)
	}
}

func TestCollectRelinquishedProcessDeath(t *testing.T) {
	for _, suffix := range []string{".collection-intent.json", ".collected.json"} {
		for _, step := range []string{"metadata-temp-synced:", "metadata-linked:", "metadata-temp-unlinked:"} {
			t.Run(step+suffix, func(t *testing.T) {
				s, root, m, a := releaseFixture(t)
				runFaultChild(t, faultChildSpec{root, m, "collect-relinquished", step + m.CheckpointID + suffix})
				if _, err := s.Collect(t.Context(), m.CheckpointID, a.ManifestSHA256); err == nil {
					t.Fatal("downgraded")
				}
				r, err := s.CollectRelinquished(t.Context(), m.CheckpointID, a)
				if err != nil || !r.Valid() || r.Authority != a || len(faultTemps(t, root)) != 0 {
					t.Fatal("crash replay", err)
				}
			})
		}
	}
}
