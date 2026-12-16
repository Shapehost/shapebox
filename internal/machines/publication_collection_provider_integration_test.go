//go:build integration && (darwin || linux)

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

type collectionDeletes struct {
	*snapshotstore.Store
	keys []string
}

func (d *collectionDeletes) Delete(ctx context.Context, key string) error {
	d.keys = append(d.keys, key)
	return d.Store.Delete(ctx, key)
}

// Run only with a disposable loopback store and a precreated test bucket.
// The harness removes the whole fixture, including the surviving publication.
func TestPublicationCollectionProvider(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_COLLECTION_PROVIDER") != "1" {
		t.Skip("requires disposable local S3 and PostgreSQL fixtures")
	}
	endpoint := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT")
	u, err := url.Parse(endpoint)
	if err != nil || u.Port() == "" || endpoint != "http://127.0.0.1:"+u.Port() || !strings.HasPrefix(os.Getenv("SHAPEBOX_TEST_S3_BUCKET"), "shapebox-test-") {
		t.Fatal("requires a loopback test bucket")
	}
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	fixture, _, dest := recoveryBackend(t)
	// Bypass the recovery fixture's memory copy for every provider operation.
	store := fixture.(teeBackend).primary.(*snapshotstore.Store)
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	raw, err := json.Marshal(dest)
	if err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: dest.ID, Scope: dest.Scope, ConfigSHA256: sum(raw), Enabled: true}
	quota := PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}
	if err = s.ConfigurePublicationQuota(ctx, "admin", "project", quota); err != nil {
		t.Fatal(err)
	}

	root, data := make([]byte, 128<<20), make([]byte, 128<<20)
	copy(root, "shared root")
	publish := func(name string) (SnapshotPublication, string) {
		t.Helper()
		clear(data)
		copy(data, name)
		snap, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, name)
		if err != nil {
			t.Fatal(err)
		}
		m := hostruntime.SnapshotManifest{Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready",
			Root: hostruntime.SnapshotDisk{Bytes: int64(len(root)), SHA256: sum(root)},
			Data: hostruntime.SnapshotDisk{Bytes: int64(len(data)), SHA256: sum(data)}, CreatedAt: snap.Command.IssuedAt.Add(time.Millisecond)}
		if _, _, err = s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID, CommandSHA256: snap.Command.SHA256(), SnapshotID: snap.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}); err != nil {
			t.Fatal(err)
		}
		p, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, name+"-publish", backend)
		if err != nil {
			t.Fatal(err)
		}
		cmd, err := s.NextPublication(ctx, cert, backend)
		if err != nil || cmd == nil || cmd.PublicationID != p.ID {
			t.Fatal("dispatch", err)
		}
		published, err := engine.Publish(ctx, p.Source, p.ID, bytes.NewReader(root), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		completion, _, err := s.CompletePublication(ctx, cert, PublicationResult{Command: *cmd, ManifestSHA256: published.ManifestSHA256})
		if err != nil {
			t.Fatal(err)
		}
		release := hostruntime.ExportStatus{Version: 1, Command: *cmd, CommandSHA256: cmd.SHA256(), State: "released", Decision: &completion.Decision}
		if _, _, err = s.CompletePublicationRelease(ctx, cert, release); err != nil {
			t.Fatal(err)
		}
		return p, published.ManifestSHA256
	}
	target, pin := publish("target")
	live, livePin := publish("protector")
	quota.RemoteMiB = target.RemoteMiB + live.RemoteMiB
	if err = s.ConfigurePublicationQuota(ctx, "admin", "project", quota); err != nil {
		t.Fatal(err)
	}
	inventory := func(chunks, manifests int) {
		t.Helper()
		for prefix, want := range map[string]int{"projects/project/chunks/": chunks, "projects/project/publications/": manifests} {
			keys, more, err := store.List(ctx, prefix, "", 10)
			if err != nil || more || len(keys) != want {
				t.Fatalf("%s got %d want %d more=%v err=%v", prefix, len(keys), want, more, err)
			}
		}
	}
	inventory(3, 2)
	tomb, _, err := s.TombstonePublication(ctx, "operator", "project", target.ID, "delete", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := s.NextPublicationCollectionPage(ctx, cert, backend, &backend); err != nil || page != nil {
		t.Fatal("grace period", err)
	}
	expireGrace(t, db, ctx, target.ID)
	claim := func() PublicationCollectionRun {
		t.Helper()
		page, err := s.NextPublicationCollectionPage(ctx, cert, backend, &backend)
		if err != nil {
			t.Fatal(err)
		}
		run := fetchCollectionRun(t, s, ctx, cert, page)
		plan := run.Collection.Plan
		if run.Collection.TombstoneOperationID != tomb.OperationID || plan.Target.ID != target.ID || plan.Target.ManifestSHA256 != pin || len(plan.Protectors) != 1 || plan.Protectors[0].ID != live.ID || plan.Protectors[0].ManifestSHA256 != livePin {
			t.Fatal("plan does not pin both publications")
		}
		return run
	}
	first := claim()
	deletes := &collectionDeletes{Store: store}
	cut, cancel := context.WithCancel(ctx)
	defer cancel()
	checkpoint := func(next snapshotpublication.CollectionProgress) error {
		_, replay, err := s.ReportPublicationCollectionProgress(ctx, cert, PublicationCollectionProgressReport{
			PublicationID: target.ID, TombstoneOperationID: tomb.OperationID, PlanSHA256: first.Collection.PlanSHA256, Attempt: first.Attempt, Progress: next})
		if err != nil || replay {
			t.Fatal("checkpoint", replay, err)
		}
		cancel()
		return nil
	}
	_, err = engine.CollectRun(cut, deletes, first.Collection.Plan, snapshotpublication.CollectionRun{CheckpointEvery: 1, Checkpoint: checkpoint})
	if !errors.Is(err, context.Canceled) || len(deletes.keys) != 1 || !strings.HasPrefix(deletes.keys[0], "projects/project/chunks/") {
		t.Fatal("interruption", err)
	}
	inventory(2, 2)
	check := func(committed bool) {
		t.Helper()
		if remoteHeld(t, db, ctx, target.ID) == committed || !remoteHeld(t, db, ctx, live.ID) {
			t.Fatal("incorrect remote reservations")
		}
	}
	check(false)
	second := claim()
	if second.Attempt != first.Attempt+1 || second.Collection.PlanSHA256 != first.Collection.PlanSHA256 || second.Progress.DeletedChunks != 1 || second.Progress.ChunkAfter != deletes.keys[0] {
		t.Fatal("lost durable cursor")
	}
	report, err := engine.CollectRun(ctx, deletes, second.Collection.Plan, snapshotpublication.CollectionRun{From: second.Progress})
	if err != nil || report.TargetChunks != 2 || report.DeletedChunks != 1 || report.RetainedSharedChunks != 1 || report.ProtectorsRead != 1 || !report.ManifestDeleted || !report.ManifestAbsenceChecked {
		t.Fatal("resumed collection", report, err)
	}
	if len(deletes.keys) != 2 || deletes.keys[1] != "projects/project/publications/"+target.ID+"/manifest-v1.json" {
		t.Fatal("unexpected delete sequence")
	}
	inventory(2, 1)
	result := PublicationCollectionResult{PublicationID: target.ID, TombstoneOperationID: tomb.OperationID, PlanSHA256: second.Collection.PlanSHA256, Report: report}
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationTombstone, bool, error) {
		return store.CompletePublicationCollection(ctx, cert, result)
	}, check)
	if got.OperationID != tomb.OperationID || got.CollectedAt == nil || got.Collection == nil {
		t.Fatal("missing collection receipt")
	}
	inventory(2, 1)
	rehashRecoveryPair(t, store, cprecovery.ArtifactReference{Source: live.Source, PublicationID: live.ID, ManifestVersion: 1, ManifestSHA256: livePin})
	next, replay, err := s.CreatePublication(ctx, "operator", "project", target.SnapshotID, "replacement", backend)
	if err != nil || replay || next.RemoteMiB != target.RemoteMiB || !remoteHeld(t, db, ctx, next.ID) {
		t.Fatal("replacement", err)
	}
	if _, _, err = s.CreatePublication(ctx, "operator", "project", live.SnapshotID, "over-limit", backend); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("quota after replay", err)
	}
	check(true)
}
