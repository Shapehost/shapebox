package checkpointpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxMarkerBytes = 4 << 10

var (
	ErrMarkerUnavailable = errors.New("consumption_marker_unavailable")
	ErrBucketUnprotected = errors.New("durable_bucket_unprotected")
	ErrConsumedRemote    = errors.New("checkpoint_consumed_remote")
)

// MarkerBackend is an offline test boundary. Protected must confirm versioning,
// object lock and a default retention. PutMarkerIfAbsent must use If-None-Match: *
// and explicit COMPLIANCE retention. ReadMarker must fetch the given version ID
// with its last-modified and retention metadata and bound the read to MaxMarkerBytes + 1.
type MarkerBackend interface {
	markerReader
	PutMarkerIfAbsent(context.Context, string, []byte, time.Time) error
}

type markerReader interface {
	Protected(context.Context) (bool, error)
	MarkerVersions(context.Context, string) (MarkerHistory, error)
	ReadMarker(context.Context, string, string) (MarkerObject, error)
}

// Complete attests to an exhaustive exact-key list with authoritative provider
// ordering, newest data first. Never sort data by timestamps or version IDs.
// Delete markers may be listed separately, as in S3 ListObjectVersions.
// Their timestamps must establish that an earlier data version survives.
type MarkerHistory struct {
	Complete bool
	Versions []MarkerVersion
}

type MarkerVersion struct {
	Key, ID  string
	Delete   bool
	Modified time.Time
}

type MarkerObject struct {
	VersionID, Mode       string
	Modified, RetainUntil time.Time
	Body                  []byte
}

// MarkerConsumer uses the enrolled node identity (migration 0027).
type MarkerConsumer struct {
	MachineID         string `json:"machine_id"`
	NodeID            string `json:"node_id"`
	Kind              string `json:"kind"`
	TransferAttemptID string `json:"transfer_attempt_id,omitempty"`
}

type ConsumptionMarker struct {
	CheckpointID          string         `json:"checkpoint_id"`
	DurableManifestSHA256 string         `json:"durable_manifest_sha256"`
	Consumer              MarkerConsumer `json:"consumer"`
	Time                  time.Time      `json:"time"`
}

type MarkerReceipt struct {
	VersionID, SHA256 string
}

func markerKey(project, id string) string {
	if !acknowledgementID.MatchString(project) || !acknowledgementID.MatchString(id) {
		return ""
	}
	return "projects/" + project + "/checkpoints/" + id + "/consumed.json"
}

func (m ConsumptionMarker) canonical() ([]byte, error) {
	c := m.Consumer
	if !acknowledgementID.MatchString(m.CheckpointID) || !publicationDigest.MatchString(m.DurableManifestSHA256) ||
		!acknowledgementID.MatchString(c.MachineID) || !acknowledgementID.MatchString(c.NodeID) ||
		m.Time.IsZero() || m.Time.Location() != time.UTC ||
		!(c.Kind == "local_resume" && c.TransferAttemptID == "" || c.Kind == "cross_host" && acknowledgementID.MatchString(c.TransferAttemptID)) {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > MaxMarkerBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}

func oldestData(key string, h MarkerHistory) (MarkerVersion, error) {
	if !h.Complete || len(h.Versions) > 10000 {
		return MarkerVersion{}, ErrMarkerUnavailable
	}
	var oldest MarkerVersion
	var earliestDelete time.Time
	seen := make(map[string]bool, len(h.Versions))
	for _, v := range h.Versions {
		if v.Key != key || v.ID == "" || len(v.ID) > 1024 || v.ID == "null" || !utf8.ValidString(v.ID) ||
			strings.IndexFunc(v.ID, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 ||
			seen[v.ID] || v.Modified.IsZero() {
			return MarkerVersion{}, ErrMarkerUnavailable
		}
		seen[v.ID] = true
		if v.Delete {
			if earliestDelete.IsZero() || v.Modified.Before(earliestDelete) {
				earliestDelete = v.Modified
			}
			continue
		}
		if !oldest.Modified.IsZero() && v.Modified.After(oldest.Modified) {
			return MarkerVersion{}, ErrMarkerUnavailable
		}
		oldest = v
	}
	// A delete without strictly earlier surviving data may hide a lost
	// original. Equal timestamps cannot order separate data and delete lists.
	if !earliestDelete.IsZero() && (oldest.ID == "" || !oldest.Modified.Before(earliestDelete)) {
		return MarkerVersion{}, ErrMarkerUnavailable
	}
	return oldest, nil
}

func verifyMarker(obj MarkerObject, version MarkerVersion, want ConsumptionMarker, until time.Time) (MarkerReceipt, error) {
	var got ConsumptionMarker
	// ListObjectVersions can carry subsecond timestamps, while the GET
	// Last-Modified header only carries whole seconds.
	if obj.VersionID != version.ID || obj.Modified.IsZero() || obj.Modified.Unix() != version.Modified.Unix() {
		return MarkerReceipt{}, ErrMarkerUnavailable
	}
	if len(obj.Body) > MaxMarkerBytes || json.Unmarshal(obj.Body, &got) != nil {
		return MarkerReceipt{}, ErrMarkerUnavailable
	}
	if obj.Mode != "COMPLIANCE" || !obj.RetainUntil.After(version.Modified) || !obj.RetainUntil.After(obj.Modified) || obj.RetainUntil.Before(until) || !until.After(time.Now()) {
		return MarkerReceipt{}, ErrBucketUnprotected
	}
	raw, err := got.canonical()
	if err != nil || !bytes.Equal(raw, obj.Body) || got.CheckpointID != want.CheckpointID ||
		got.DurableManifestSHA256 != want.DurableManifestSHA256 {
		return MarkerReceipt{}, ErrMarkerUnavailable
	}
	if got.Consumer != want.Consumer {
		return MarkerReceipt{}, ErrConsumedRemote
	}
	return MarkerReceipt{version.ID, sumBytes(raw)}, nil
}

func checkMarkerProtection(ctx context.Context, b markerReader, until time.Time) error {
	ok, err := b.Protected(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return ErrMarkerUnavailable
	}
	if !ok || !until.After(time.Now()) {
		return ErrBucketUnprotected
	}
	return nil
}

// CheckMarker exercises the offline §4.6 protocol. The caller must supply the
// absolute retention horizon covering backup retention plus tombstone grace.
// The marker time is informational. A receipt is never a grant to launch.
func CheckMarker(ctx context.Context, b MarkerBackend, project string, m ConsumptionMarker, until time.Time) (MarkerReceipt, error) {
	key := markerKey(project, m.CheckpointID)
	raw, err := m.canonical()
	if ctx == nil || b == nil || key == "" || err != nil {
		return MarkerReceipt{}, ErrInvalid
	}
	if until.Location() != time.UTC || until.Nanosecond() != 0 || !until.After(time.Now()) {
		return MarkerReceipt{}, ErrBucketUnprotected
	}
	for range 3 {
		if ctx.Err() != nil {
			return MarkerReceipt{}, ctx.Err()
		}
		if err := checkMarkerProtection(ctx, b, until); err != nil {
			return MarkerReceipt{}, err
		}
		// Even a successful PUT can hide a prior consumption under a delete marker.
		_ = b.PutMarkerIfAbsent(ctx, key, bytes.Clone(raw), until)
		if ctx.Err() != nil {
			return MarkerReceipt{}, ctx.Err()
		}
		receipt, err := readOldestMarker(ctx, b, key, m, until)
		if err != nil {
			return MarkerReceipt{}, err
		}
		if receipt.VersionID == "" {
			continue
		}
		return receipt, nil
	}
	return MarkerReceipt{}, ErrMarkerUnavailable
}

// readOldestMarker returns a zero receipt only for a complete empty history.
// Initial consumption may retry that case. A claimed import must refuse it.
func readOldestMarker(ctx context.Context, b markerReader, key string, m ConsumptionMarker, until time.Time) (MarkerReceipt, error) {
	h, err := b.MarkerVersions(ctx, key)
	if ctx.Err() != nil {
		return MarkerReceipt{}, ctx.Err()
	}
	if err != nil {
		return MarkerReceipt{}, ErrMarkerUnavailable
	}
	version, err := oldestData(key, h)
	if err != nil {
		return MarkerReceipt{}, err
	}
	if version.ID == "" {
		return MarkerReceipt{}, nil
	}
	obj, err := b.ReadMarker(ctx, key, version.ID)
	if ctx.Err() != nil {
		return MarkerReceipt{}, ctx.Err()
	}
	if err != nil {
		return MarkerReceipt{}, ErrMarkerUnavailable
	}
	receipt, err := verifyMarker(obj, version, m, until)
	if err != nil {
		return MarkerReceipt{}, err
	}
	if err := checkMarkerProtection(ctx, b, until); err != nil {
		return MarkerReceipt{}, err
	}
	return receipt, nil
}
