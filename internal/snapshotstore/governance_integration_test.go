//go:build integration

package snapshotstore

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Disposable loopback MinIO only. The test administrator creates a new
// bucket and the existing protection fixture removes it and all its versions.
// No product operation receives a version ID or requests a retention override.
func TestLocalGovernanceCollection(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_S3_LOCAL_GOVERNANCE") != "1" {
		t.Skip("requires disposable loopback MinIO")
	}
	const origin = "http://127.0.0.1:"
	endpoint := os.Getenv(envEndpoint)
	addr, err := netip.ParseAddrPort(strings.TrimPrefix(endpoint, "http://"))
	if err != nil || !strings.HasPrefix(endpoint, origin) || !addr.Addr().IsLoopback() || addr.Port() == 0 || os.Getenv(envTLS) != "" {
		t.Fatal("requires explicit HTTP loopback endpoint")
	}
	p := protectionContract(t)
	ctx := t.Context()
	bucket := p.bucket(t, true)
	name := aws.String(bucket)
	// An ordinary version delete must succeed for this principal without
	// default retention. Otherwise an access-policy denial could mask a
	// provider that never enforced the lock.
	control := aws.String("sec04/unlocked-control")
	put, err := p.raw.PutObject(ctx, &s3.PutObjectInput{Bucket: name, Key: control, Body: strings.NewReader("unlocked")})
	if err != nil || aws.ToString(put.VersionId) == "" || *put.VersionId == "null" {
		t.Fatal("missing unlocked version", err)
	}
	if _, err = p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: name, Key: control, VersionId: put.VersionId}); err != nil {
		t.Fatal("unlocked version deletion", err)
	}

	_, err = p.raw.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: name,
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeGovernance, Days: aws.Int32(1)}}}})
	if err != nil {
		t.Fatal(err)
	}
	store := p.store(t, bucket)
	if got, err := store.BucketProtection(ctx); err != nil || got != (BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}) {
		t.Fatal("protection", got, err)
	}
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}

	shared, orphan, live := []byte("shared root"), []byte("collect me"), []byte("keep me")
	payloads := map[string][]byte{}
	manifestKey := func(id string) string { return "sec04/projects/project/publications/" + id + "/manifest-v1.json" }
	publish := func(label string, data []byte) snapshotpublication.ManifestRef {
		t.Helper()
		id := strings.Repeat(label, 32)
		spec := contractSource(id, shared, data)
		pub, err := engine.Publish(ctx, spec, id, bytes.NewReader(shared), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pub.Manifest.Canonical()
		if err != nil || hash(raw) != pub.ManifestSHA256 {
			t.Fatal("manifest pin", err)
		}
		payloads[manifestKey(id)] = raw
		payloads["sec04/"+chunk(hash(data))] = data
		return snapshotpublication.ManifestRef{ID: id, Source: spec, Version: 1, ManifestSHA256: pub.ManifestSHA256}
	}
	started := time.Now()
	target := publish("a", orphan)
	protector := publish("b", live)
	payloads["sec04/"+chunk(hash(shared))] = shared
	hidden := map[string]bool{manifestKey(target.ID): true, "sec04/" + chunk(hash(orphan)): true}
	versions := map[string]string{}
	inventory := func(collected bool) map[string]string {
		t.Helper()
		listed, err := p.raw.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: name})
		if err != nil || aws.ToBool(listed.IsTruncated) || len(listed.Versions) != len(payloads) {
			t.Fatal("expected all five payload versions", err)
		}
		seen := map[string]string{}
		for _, v := range listed.Versions {
			k, id := aws.ToString(v.Key), aws.ToString(v.VersionId)
			wantLatest := !(collected && hidden[k])
			if payloads[k] == nil || id == "" || id == "null" || seen[k] != "" || v.IsLatest == nil || *v.IsLatest != wantLatest {
				t.Fatal("unexpected data version")
			}
			seen[k] = id
		}
		if !collected {
			if len(listed.DeleteMarkers) != 0 {
				t.Fatal("unexpected initial markers")
			}
			versions = seen
			return nil
		}
		if !maps.Equal(versions, seen) || len(listed.DeleteMarkers) != len(hidden) {
			t.Fatal("version loss or wrong marker count")
		}
		markers := map[string]string{}
		for _, m := range listed.DeleteMarkers {
			k, id := aws.ToString(m.Key), aws.ToString(m.VersionId)
			if !hidden[k] || !aws.ToBool(m.IsLatest) || markers[k] != "" || id == "" || id == "null" {
				t.Fatal("unexpected delete marker")
			}
			markers[k] = id
		}
		return markers
	}
	inventory(false)
	for k, id := range versions {
		lock, err := p.raw.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: name, Key: aws.String(k), VersionId: aws.String(id)})
		if err != nil || lock.Retention == nil || lock.Retention.Mode != types.ObjectLockRetentionModeGovernance ||
			lock.Retention.RetainUntilDate == nil || lock.Retention.RetainUntilDate.Before(started.Add(24*time.Hour-time.Second)) ||
			lock.Retention.RetainUntilDate.After(time.Now().Add(24*time.Hour+time.Second)) {
			t.Fatal("missing one-day retention", err)
		}
		_, err = p.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: name, Key: aws.String(k), VersionId: aws.String(id)})
		var api smithy.APIError
		if !errors.As(err, &api) || api.ErrorCode() != "InvalidRequest" || !strings.Contains(api.ErrorMessage(), "WORM protected") {
			t.Fatal("expected a MinIO WORM refusal for the retained version", err)
		}
	}
	plan := snapshotpublication.CollectionPlan{Target: target, Protectors: []snapshotpublication.ManifestRef{protector}}
	report, err := engine.Collect(ctx, store, plan)
	if err != nil || !report.ManifestDeleted || !report.ManifestAbsenceChecked || report.DeletedChunks != 1 || report.RetainedSharedChunks != 1 {
		t.Fatal("collection", report, err)
	}
	markers := inventory(true)
	if replay, err := engine.Collect(ctx, store, plan); err != nil || !replay.ManifestAbsentBefore || !maps.Equal(markers, inventory(true)) {
		t.Fatal("replay", replay, err)
	}
	if _, err := engine.Lookup(ctx, target.Source, target.ID); !errors.Is(err, snapshotpublication.ErrNotFound) {
		t.Fatal("target visible", err)
	}
	root, data := make(scratch, len(shared)), make(scratch, len(live))
	if _, err := engine.RestoreVersionedPinnedToScratch(ctx, protector.Source, protector.ID, protector.Version, protector.ManifestSHA256, root, data); err != nil || !bytes.Equal(root, shared) || !bytes.Equal(data, live) {
		t.Fatal("shared publication unavailable", err)
	}
	for k, id := range versions {
		obj, err := p.raw.GetObject(ctx, &s3.GetObjectInput{Bucket: name, Key: aws.String(k), VersionId: aws.String(id)})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(io.LimitReader(obj.Body, int64(len(payloads[k]))+1))
		if closeErr := obj.Body.Close(); err != nil || closeErr != nil || aws.ToString(obj.VersionId) != id || !bytes.Equal(raw, payloads[k]) {
			t.Fatal("original version missing or altered", err, closeErr)
		}
	}
	t.Logf("verified %d retained versions and %d stable delete markers after replay", len(versions), len(markers))
}
