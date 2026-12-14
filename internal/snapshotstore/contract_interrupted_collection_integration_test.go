//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Change only the current version of a pinned protector after a durable
// checkpoint. The key listing remains identical. No additional key may be
// deleted until an administrator restores the original manifest version.
func TestContractBucketInterruptedCollection(t *testing.T) {
	for _, name := range []string{"ordinary", "sweep", "sweep after final window"} {
		t.Run(name, func(t *testing.T) {
			p := protectionContract(t)
			ctx := t.Context()
			bucket := p.bucket(t, false)
			if _, err := p.raw.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(bucket), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
				t.Fatal(err)
			}
			store := p.store(t, bucket)
			engine, err := snapshotpublication.New(store)
			if err != nil {
				t.Fatal(err)
			}
			shared, orphan, live := []byte("shared"), []byte("orphan"), []byte("protected")
			publish := func(id string, data []byte) (snapshotpublication.ManifestRef, snapshotpublication.Publication) {
				t.Helper()
				id = strings.Repeat(id, 32)
				spec := contractSource(id, shared, data)
				pub, err := engine.Publish(ctx, spec, id, bytes.NewReader(shared), bytes.NewReader(data))
				if err != nil {
					t.Fatal(err)
				}
				return snapshotpublication.ManifestRef{ID: id, Source: spec, Version: 1, ManifestSHA256: pub.ManifestSHA256}, pub
			}
			target, _ := publish("a", orphan)
			protector, pub := publish("b", live)
			plan := snapshotpublication.CollectionPlan{Target: target, Protectors: []snapshotpublication.ManifestRef{protector}, Sweep: name != "ordinary"}
			if plan.Sweep {
				plan.Target.ManifestSHA256 = ""
			}
			cp := &progressStore{t: t, sweep: plan.Sweep}
			cut, cancel := context.WithCancel(ctx)
			defer cancel()
			checkpoint := func(next snapshotpublication.CollectionProgress) error {
				err := cp.checkpoint(next)
				if name != "sweep after final window" || next.Window == nil {
					cancel()
				}
				return err
			}
			if _, err = engine.CollectRun(cut, store, plan, snapshotpublication.CollectionRun{CheckpointEvery: 1, Checkpoint: checkpoint}); !errors.Is(err, context.Canceled) {
				t.Fatal("did not interrupt collection", err)
			}
			if name == "sweep" && (cp.accepted.Window == nil || !cp.accepted.Window.MarksComplete || cp.accepted.DeletedChunks != 0) ||
				name == "sweep after final window" && (cp.accepted.Window != nil || cp.accepted.ListedChunks != 3 || cp.accepted.DeletedChunks != 1) ||
				name == "ordinary" && cp.accepted.DeletedChunks != 1 {
				t.Fatalf("unexpected interruption: %+v", cp.accepted)
			}
			store.Close()
			store = p.store(t, bucket)
			engine, err = snapshotpublication.New(store)
			if err != nil {
				t.Fatal(err)
			}
			manifest := aws.String("sec04/projects/project/publications/" + protector.ID + "/manifest-v1.json")
			current := func() string {
				t.Helper()
				head, err := p.raw.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: manifest})
				if err != nil || aws.ToString(head.VersionId) == "" || *head.VersionId == "null" {
					t.Fatal("missing protector version", err)
				}
				return *head.VersionId
			}
			original := current()
			// A canonical, source-bound manifest whose data extent differs from
			// the approved one must still fail the independently held digest pin.
			pub.Manifest.Data.Extents[0].SHA256 = hash(orphan)
			replacement, err := pub.Manifest.Canonical()
			if err != nil || hash(replacement) == protector.ManifestSHA256 {
				t.Fatal("replacement", err)
			}
			put, err := p.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: manifest, Body: bytes.NewReader(replacement)})
			if err != nil || current() != aws.ToString(put.VersionId) || current() == original {
				t.Fatal("protector did not change version", err)
			}
			run := snapshotpublication.CollectionRun{From: cp.accepted, Checkpoint: cp.checkpoint}
			deletes := &countingStore{Store: store, budget: 10, deleted: map[string]int{}, cancel: cancel}
			reports := cp.reports
			if _, err := engine.CollectRun(ctx, deletes, plan, run); !errors.Is(err, snapshotpublication.ErrRetained) || !errors.Is(err, snapshotpublication.ErrConflict) || len(deletes.deleted) != 0 || cp.reports != reports {
				t.Fatalf("changed pin: deletions %v, progress %d, error %v", deletes.deleted, cp.reports, err)
			}
			if _, err = p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: manifest, VersionId: put.VersionId}); err != nil || current() != original {
				t.Fatal("original version missing", err)
			}
			report, err := engine.CollectRun(ctx, deletes, plan, run)
			if err != nil || !report.ManifestDeleted || !report.ManifestAbsenceChecked || report.DeletedChunks != 1 || !plan.Sweep && report.RetainedSharedChunks != 1 || plan.Sweep && report.RetainedSharedChunks != 2 {
				t.Fatalf("retry: %+v, %v", report, err)
			}
			// Replay after a lost completion must not add another delete marker.
			if _, err = engine.CollectRun(ctx, deletes, plan, snapshotpublication.CollectionRun{From: cp.accepted}); err != nil {
				t.Fatal("completion replay", err)
			}
			versions, err := p.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket)})
			if err != nil || aws.ToBool(versions.IsTruncated) || len(versions.Versions) != 5 || len(versions.DeleteMarkers) != 2 {
				t.Fatal("unexpected physical retention", err)
			}
			want := map[string]bool{"sec04/" + chunk(hash(orphan)): true, "sec04/projects/project/publications/" + target.ID + "/manifest-v1.json": true}
			for _, marker := range versions.DeleteMarkers {
				key := aws.ToString(marker.Key)
				if !want[key] || !aws.ToBool(marker.IsLatest) {
					t.Fatal("unexpected delete marker", key)
				}
				delete(want, key)
			}
			root, data := make(scratch, len(shared)), make(scratch, len(live))
			if _, err := engine.RestoreVersionedPinnedToScratch(ctx, protector.Source, protector.ID, protector.Version, protector.ManifestSHA256, root, data); err != nil || !bytes.Equal(root, shared) || !bytes.Equal(data, live) {
				t.Fatal("live publication lost", err)
			}
		})
	}
}
