package checkpointpublication

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// The test bucket has a handful of versions. Reject truncation rather than
// trusting a partial list or assembling pages from different observations.
type markerMinIO struct{ checkpointMinIO }

func (b markerMinIO) Protected(ctx context.Context) (bool, error) {
	v, err := b.api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: b.bucket})
	if err != nil || v.Status != types.BucketVersioningStatusEnabled {
		return false, err
	}
	lock, err := b.api.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: b.bucket})
	if err != nil {
		return false, err
	}
	cfg := lock.ObjectLockConfiguration
	if cfg == nil || cfg.ObjectLockEnabled != types.ObjectLockEnabledEnabled || cfg.Rule == nil || cfg.Rule.DefaultRetention == nil {
		return false, nil
	}
	r := cfg.Rule.DefaultRetention
	return r.Mode == types.ObjectLockRetentionModeCompliance && aws.ToInt32(r.Days) > 0, nil
}
func (b markerMinIO) PutMarkerIfAbsent(ctx context.Context, key string, body []byte, until time.Time) error {
	_, err := b.api.PutObject(ctx, &s3.PutObjectInput{
		Bucket: b.bucket, Key: aws.String(key), Body: bytes.NewReader(body), IfNoneMatch: aws.String("*"),
		ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &until,
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	return err
}
func (b markerMinIO) MarkerVersions(ctx context.Context, key string) (MarkerHistory, error) {
	list, err := b.api.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: b.bucket, Prefix: aws.String(key)})
	if err != nil {
		return MarkerHistory{}, err
	}
	h := MarkerHistory{Complete: list.IsTruncated != nil && !*list.IsTruncated && aws.ToString(list.NextKeyMarker) == "" && aws.ToString(list.NextVersionIdMarker) == ""}
	for _, v := range list.Versions {
		h.Versions = append(h.Versions, MarkerVersion{Key: aws.ToString(v.Key), ID: aws.ToString(v.VersionId), Modified: aws.ToTime(v.LastModified)})
	}
	for _, v := range list.DeleteMarkers {
		h.Versions = append(h.Versions, MarkerVersion{Key: aws.ToString(v.Key), ID: aws.ToString(v.VersionId), Modified: aws.ToTime(v.LastModified), Delete: true})
	}
	return h, nil
}
func (b markerMinIO) ReadMarker(ctx context.Context, key, id string) (MarkerObject, error) {
	r, err := b.api.GetObject(ctx, &s3.GetObjectInput{Bucket: b.bucket, Key: aws.String(key), VersionId: aws.String(id)})
	if err != nil {
		return MarkerObject{}, err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxMarkerBytes+1))
	closeErr := r.Body.Close()
	if err != nil {
		return MarkerObject{}, err
	}
	if closeErr != nil {
		return MarkerObject{}, closeErr
	}
	return MarkerObject{VersionID: aws.ToString(r.VersionId), Modified: aws.ToTime(r.LastModified), Mode: string(r.ObjectLockMode), RetainUntil: aws.ToTime(r.ObjectLockRetainUntilDate), Body: body}, nil
}

func exerciseLockedBucket(t *testing.T, api *s3.Client) {
	t.Helper()
	ctx := t.Context()
	b := markerMinIO{checkpointMinIO{api, aws.String("synthetic-markers")}}
	if _, err := api.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: b.bucket, ObjectLockEnabledForBucket: aws.Bool(true)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.Protected(ctx); err != nil || ok {
		t.Fatal("unexpected protection before default retention", err)
	}
	_, err := api.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: b.bucket,
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeCompliance, Days: aws.Int32(1)}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("imported claim readback", func(t *testing.T) {
		ctx := t.Context()
		f := importedMarkerCase(t)
		key := markerKey(f.b.ProjectID, f.b.CheckpointID)
		pin, err := CheckMarker(ctx, b, f.b.ProjectID, f.expected, f.until)
		if err != nil {
			t.Fatal(err)
		}
		before, err := b.MarkerVersions(ctx, key)
		if err != nil || !before.Complete || len(before.Versions) != 1 || before.Versions[0].ID != pin.VersionID {
			t.Fatal("missing original version", err)
		}
		if err := f.replay(ctx, b, pin, f.claimed); err != nil {
			t.Fatal(err)
		}
		if err := f.replay(ctx, b, pin, f.running); err != nil {
			t.Fatal(err)
		}
		bad := pin
		bad.VersionID = "unconfirmed"
		if err := f.replay(ctx, b, bad, f.running); err != ErrMarkerUnavailable {
			t.Fatal("accepted wrong version", err)
		}
		after, err := b.MarkerVersions(ctx, key)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("replay changed marker history", err)
		}
	})
	exerciseMarkerContenders(t, b)
	var hidden string
	exerciseMarkerHistory(t, b, func(key string) error {
		hidden = key
		// Version listings separate data and delete markers. Ensure the
		// local test server can establish their order even at second precision.
		first, err := b.MarkerVersions(ctx, key)
		if err != nil {
			return err
		}
		if !first.Complete || len(first.Versions) != 1 {
			return ErrMarkerUnavailable
		}
		if pause := time.Until(first.Versions[0].Modified.Truncate(time.Second).Add(time.Second)); pause > 0 {
			if pause > 2*time.Second {
				return ErrMarkerUnavailable
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pause):
			}
		}
		response, err := api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: b.bucket, Key: aws.String(key)})
		if err != nil {
			return err
		}
		if !aws.ToBool(response.DeleteMarker) {
			return ErrInvalid
		}
		return nil
	})
	h, err := b.MarkerVersions(ctx, hidden)
	if err != nil || !h.Complete || len(h.Versions) != 3 || !h.Versions[2].Delete {
		t.Fatalf("expected two protected data versions and a delete marker, got %d versions, err=%v", len(h.Versions), err)
	}
}

// Race one local resume and multiple attempts on the same target. Nothing
// except the per-version readback can decide which request won.
func exerciseMarkerContenders(t *testing.T, b markerMinIO) {
	t.Helper()
	ctx := t.Context()
	p, m, until := markerFixture()
	m.CheckpointID = fmt.Sprintf("%032x", 101)
	const n = 8
	type result struct {
		marker  ConsumptionMarker
		receipt MarkerReceipt
		err     error
	}
	start := make(chan struct{})
	done := make(chan result, n)
	for i := range n {
		candidate := m
		if i > 0 {
			candidate.Consumer.Kind = "cross_host"
			candidate.Consumer.TransferAttemptID = fmt.Sprintf("%032x", i)
		}
		go func() {
			<-start
			r, err := CheckMarker(ctx, b, p, candidate, until)
			done <- result{candidate, r, err}
		}()
	}
	close(start)
	var winner result
	var wins int
	for range n {
		got := <-done
		if got.err == nil {
			wins++
			winner = got
		} else if got.err != ErrConsumedRemote || got.receipt != (MarkerReceipt{}) {
			t.Errorf("unexpected loser result %+v", got)
		}
	}
	h, err := b.MarkerVersions(ctx, markerKey(p, m.CheckpointID))
	if wins != 1 || err != nil || !h.Complete || len(h.Versions) != 1 || h.Versions[0].Delete || h.Versions[0].ID != winner.receipt.VersionID {
		t.Fatalf("wins=%d history=%+v err=%v", wins, h, err)
	}
	raw, err := winner.marker.canonical()
	if err != nil || winner.receipt.SHA256 != sumBytes(raw) {
		t.Fatal("receipt did not bind winner", err)
	}
	winner.marker.Time = winner.marker.Time.Add(time.Minute)
	if r, err := CheckMarker(ctx, b, p, winner.marker, until); err != nil || r != winner.receipt {
		t.Fatal("winner retry did not recover original receipt", r, err)
	}
}
