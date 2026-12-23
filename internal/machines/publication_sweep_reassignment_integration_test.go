//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Keep the object store local while using the real sweep and database checkpoints.
type sweepObjects struct {
	recoveryMemoryBackend
	deleted []string
}

func (b *sweepObjects) List(ctx context.Context, prefix, after string, limit int) ([]string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var keys []string
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys[:min(limit, len(keys))], len(keys) > limit, ctx.Err()
}

func (b *sweepObjects) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.deleted = append(b.deleted, key)
	delete(b.objects, key)
	return nil
}

func TestCanceledSweepNeedsReleaseReceipt(t *testing.T) {
	s, db, ctx, cert, _ := snapshotFixture(t, true, true)
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	debt := cancelDispatched(t, s, ctx, cert, backend, "missing-release")
	check := func(eligible bool, retention string) {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Publications) != 1 {
			t.Fatal("recovery history", err)
		}
		item := view.Publications[0]
		if item.Publication.ID != debt.ID || item.Publication.State != "canceled_dispatched" || item.Retention != retention ||
			item.RemoteReservedMiB != debt.RemoteMiB || item.RemoteReleasedAt != nil || item.StagingReservedMiB != 0 || item.SourceReferenceHeld {
			t.Fatal("unexpected cancellation debt or retention", item)
		}
		if action, ok := item.Actions["delete"]; !ok || action.Eligible != eligible {
			t.Errorf("delete eligibility = %+v, want %t", action, eligible)
		}
	}
	check(true, "")
	// Simulate incomplete recovery of the cancellation row. The publication
	// still says canceled_dispatched, but the helper release is unconfirmed.
	var receipt, digest, completion []byte
	if err := db.QueryRowContext(ctx, `SELECT release_receipt,release_sha256,released_completion
		FROM snapshot_publication_cancellations WHERE publication_id=$1`, debt.ID).Scan(&receipt, &digest, &completion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_cancellations
		SET release_receipt=NULL,release_sha256=NULL,released_completion=NULL WHERE publication_id=$1`, debt.ID); err != nil {
		t.Fatal(err)
	}
	request := func() (PublicationTombstone, bool, error) {
		return s.TombstonePublication(ctx, "operator", "project", debt.ID, "delete-debt", time.Hour)
	}
	if tomb, replay, err := request(); !errors.Is(err, ErrConflict) || replay || tomb.OperationID != "" {
		t.Fatal("accepted deletion without release evidence", replay, err)
	}
	var recorded bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE publication_id=$1)
		OR EXISTS(SELECT 1 FROM snapshot_publication_collection_assignments WHERE publication_id=$1)`, debt.ID).Scan(&recorded); err != nil || recorded {
		t.Fatal("refusal created a tombstone or assignment", recorded, err)
	}
	check(false, "")
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_cancellations
		SET release_receipt=$2,release_sha256=$3,released_completion=$4 WHERE publication_id=$1`, debt.ID, string(receipt), digest, string(completion)); err != nil {
		t.Fatal(err)
	}
	check(true, "")
	if tomb, replay, err := request(); err != nil || replay || tomb.PublicationID != debt.ID {
		t.Fatal("deletion after repair", replay, err)
	}
	check(false, "tombstoned")
}

func TestCanceledSweepResumesAfterReassignment(t *testing.T) {
	t.Run("confirmed", func(t *testing.T) { testCanceledSweep(t, false) })
	t.Run("lost-reply", func(t *testing.T) { testCanceledSweep(t, true) })
}

func testCanceledSweep(t *testing.T, loseReply bool) {
	t.Helper()
	s, db, ctx, a, _ := snapshotFixture(t, true, true)
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	debt := cancelDispatched(t, s, ctx, a, backend, "interrupted-sweep")
	b := reassignmentFixture(t, db, ctx)
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", debt.ID, "delete-debt", time.Hour); err != nil {
		t.Fatal(err)
	}
	// Operator history should agree with the charge even if the worker has
	// to retry a collection or loses its final acknowledgement.
	checkHistory := func(state, collector string) {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Publications) != 1 || view.RetentionPolicy != "manual_no_automatic_expiry" {
			t.Fatal("recovery history", err)
		}
		item := view.Publications[0]
		charged := debt.RemoteMiB
		if state == "collected" {
			charged = 0
		}
		if item.Publication.ID != debt.ID || item.Retention != state || item.RemoteReservedMiB != charged || (item.RemoteReleasedAt != nil) != (state == "collected") {
			t.Fatal("retention and charge disagree", item.Retention, item.RemoteReservedMiB)
		}
		for _, action := range []string{"delete", "restore", "cancel", "delete-revoke"} {
			if a, ok := item.Actions[action]; !ok || a.Eligible != (action == "delete-revoke" && state == "tombstoned") {
				t.Fatal("incorrect eligibility", state, action)
			}
		}
		tomb, err := s.GetPublicationTombstone(ctx, "operator", "project", debt.ID)
		if err != nil || tomb == nil || tomb.CollectorNodeID != collector || (tomb.CollectionStartedAt != nil) != (state != "tombstoned") || (tomb.CollectedAt != nil) != (state == "collected") || (tomb.Collection != nil) != (state == "collected") {
			t.Fatal("operator tombstone", state, collector, err)
		}
		if tomb.CollectedAt != nil && (!tomb.CollectedAt.Equal(*item.RemoteReleasedAt) || tomb.Collection.Report.DeletedChunks != 2 || tomb.Collection.Report.RetainedSharedChunks != 2) {
			t.Fatal("operator completion receipt and charge disagree")
		}
	}
	checkHistory("tombstoned", "node-a")
	expireGrace(t, db, ctx, debt.ID)

	// A manifest outside the control-plane inventory protects two chunks.
	objects := &sweepObjects{}
	objects.objects = map[string][]byte{}
	engine, err := snapshotpublication.New(objects)
	if err != nil {
		t.Fatal(err)
	}
	disk := func(body []byte) snapshotexport.DiskSpec {
		return snapshotexport.DiskSpec{Bytes: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
	}
	root, data := []byte("live-root"), []byte("live-data")
	live := strings.Repeat("b", 32)
	spec := snapshotexport.SourceSpec{ProjectID: "project", SnapshotID: live, SourceManifestSHA256: strings.Repeat("2", 64), Root: disk(root), Data: disk(data)}
	pin, err := engine.Publish(ctx, spec, live, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var orphanKeys []string
	for _, body := range [][]byte{[]byte("orphan-1"), []byte("orphan-2")} {
		key := "projects/project/chunks/raw/" + disk(body).SHA256
		orphanKeys = append(orphanKeys, key)
		objects.objects[key] = body
	}
	slices.Sort(orphanKeys)
	next := func(cert *x509.Certificate) PublicationCollectionRun {
		t.Helper()
		page, err := s.NextPublicationCollectionPage(ctx, cert, backend, &backend)
		if err != nil || page == nil || !page.Sweep || page.PublicationID != debt.ID {
			t.Fatalf("handout %+v: %v", page, err)
		}
		return fetchCollectionRun(t, s, ctx, cert, page)
	}
	checkpoint := func(cert *x509.Certificate, run PublicationCollectionRun, progress snapshotpublication.CollectionProgress) error {
		c := run.Collection
		_, _, err := s.ReportPublicationCollectionProgress(ctx, cert, PublicationCollectionProgressReport{
			PublicationID: c.PublicationID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Attempt: run.Attempt, Progress: progress,
		})
		return err
	}
	first := next(a)
	cut, cancel := context.WithCancel(ctx)
	defer cancel()
	var saved snapshotpublication.CollectionProgress
	_, err = engine.CollectRun(cut, objects, first.Collection.Plan, snapshotpublication.CollectionRun{CheckpointEvery: 1, Checkpoint: func(p snapshotpublication.CollectionProgress) error {
		if err := checkpoint(a, first, p); err != nil {
			return err
		}
		saved = p
		if p.DeletedChunks == 1 {
			cancel()
		}
		return nil
	}})
	if !errors.Is(err, context.Canceled) || saved.Window == nil || saved.DeletedChunks != 1 || !slices.Equal(objects.deleted, orphanKeys[:1]) {
		t.Fatalf("interrupted sweep %+v deleted=%v: %v", saved, objects.deleted, err)
	}
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: debt.RemoteMiB - 1, PendingLimit: 8}); !errors.Is(err, ErrConflict) {
		t.Fatal("canceled charge missing during interruption", err)
	}

	checkHistory("collecting", "node-a")
	expireLease(t, db, ctx, debt.ID)
	if _, _, err := s.ReassignPublicationCollection(ctx, "admin", "project", debt.ID, "move", "node-b", CollectionSourceDeclaredLost, backend); err != nil {
		t.Fatal(err)
	}
	checkHistory("collecting", "node-b")
	second := next(b)
	if second.Attempt <= first.Attempt || second.Collection.PlanSHA256 != first.Collection.PlanSHA256 || !reflect.DeepEqual(second.Progress, saved) {
		t.Fatalf("unexpected resumed run %+v", second)
	}
	if err := checkpoint(a, first, saved); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("former collector checkpoint", err)
	}
	resumed, err := snapshotpublication.New(objects)
	if err != nil {
		t.Fatal(err)
	}
	report, err := resumed.CollectRun(ctx, objects, second.Collection.Plan, snapshotpublication.CollectionRun{From: second.Progress, Checkpoint: func(p snapshotpublication.CollectionProgress) error {
		return checkpoint(b, second, p)
	}})
	if err != nil || report.TargetChunks != 4 || report.DeletedChunks != 2 || report.RetainedSharedChunks != 2 || report.ForeignManifests != 1 || !slices.Equal(objects.deleted, orphanKeys) {
		t.Fatalf("resumed sweep %+v deleted=%v: %v", report, objects.deleted, err)
	}
	if got, err := resumed.Verify(ctx, spec, live); err != nil || got.ManifestSHA256 != pin.ManifestSHA256 {
		t.Fatal("live publication changed", err)
	}
	result := PublicationCollectionResult{PublicationID: debt.ID, TombstoneOperationID: second.Collection.TombstoneOperationID, PlanSHA256: second.Collection.PlanSHA256, Report: report}
	if _, _, err := s.CompletePublicationCollection(ctx, a, result); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("former collector completion", err)
	}
	// Balanced counts that omit the first deletion still contradict the checkpoint.
	short := result
	short.Report.DeletedChunks--
	short.Report.TargetChunks--
	if !short.ValidFor(second.Collection) {
		t.Fatal("short report should pass the standalone accounting checks")
	}
	if _, _, err := s.CompletePublicationCollection(ctx, b, short); !errors.Is(err, ErrConflict) || !remoteHeld(t, db, ctx, debt.ID) {
		t.Fatal("accepted incomplete accounting", err)
	}
	checkHistory("collecting", "node-b")
	if loseReply {
		for _, commit := range []bool{false, true} {
			done, replay, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationCollection(ctx, b, result)
			if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(done).IsZero() {
				t.Fatal("unconfirmed sweep completion", commit, err)
			}
			if commit {
				checkHistory("collected", "node-b")
			} else {
				checkHistory("collecting", "node-b")
			}
		}
	}
	for _, wantReplay := range []bool{loseReply, true} {
		done, replay, err := s.CompletePublicationCollection(ctx, b, result)
		if err != nil || replay != wantReplay || done.CollectedAt == nil || done.CollectorNodeID != "node-b" || remoteHeld(t, db, ctx, debt.ID) {
			t.Fatalf("completion replay=%v: %+v %v", replay, done, err)
		}
		checkHistory("collected", "node-b")
	}
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{}); err != nil {
		t.Fatal("quota still charged after completion", err)
	}
}
