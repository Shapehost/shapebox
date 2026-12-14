package checkpointpublication

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func markerFixture() (string, ConsumptionMarker, time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	return strings.Repeat("c", 32), ConsumptionMarker{
		CheckpointID: strings.Repeat("d", 32), DurableManifestSHA256: sumBytes([]byte("synthetic DCM")),
		Consumer: MarkerConsumer{MachineID: strings.Repeat("e", 32), NodeID: strings.Repeat("f", 32), Kind: "local_resume"}, Time: now,
	}, now.Add(48 * time.Hour)
}

func exerciseMarkerHistory(t *testing.T, b MarkerBackend, hide func(key string) error) {
	t.Helper()
	ctx := t.Context()
	p, m, until := markerFixture()
	key := markerKey(p, m.CheckpointID)
	first, err := CheckMarker(ctx, b, p, m, until)
	body, _ := m.canonical()
	if err != nil || first.VersionID == "" || first.SHA256 != sumBytes(body) {
		t.Fatal("first marker", first, err)
	}
	if err := hide(key); err != nil {
		t.Fatal(err)
	}
	other := m
	other.Consumer = MarkerConsumer{MachineID: strings.Repeat("b", 32), NodeID: strings.Repeat("a", 32), Kind: "cross_host", TransferAttemptID: strings.Repeat("1", 32)}
	if r, err := CheckMarker(ctx, b, p, other, until); err != ErrConsumedRemote || r != (MarkerReceipt{}) {
		t.Fatal("replacement must lose to first marker", r, err)
	}
	h, err := b.MarkerVersions(ctx, key)
	if err != nil || !h.Complete || len(h.Versions) != 3 {
		t.Fatal("expected data, delete and replacement", h, err)
	}
	var replacement string
	for _, v := range h.Versions {
		if !v.Delete && v.ID != first.VersionID {
			replacement = v.ID
		}
	}
	obj, err := b.ReadMarker(ctx, key, replacement)
	raw, _ := other.canonical()
	if replacement == "" || err != nil || !bytes.Equal(raw, obj.Body) {
		t.Fatal("second PUT not visible by version", err)
	}
	m.Time = m.Time.Add(time.Second)
	if r, err := CheckMarker(ctx, b, p, m, until); err != nil || r != first {
		t.Fatal("same consumer retry must recover original receipt", r, err)
	}
}

type markerStore struct {
	history   MarkerHistory
	objects   map[string]MarkerObject
	protected bool
	fault     string
	puts      int
}

func newMarkerStore() *markerStore {
	return &markerStore{history: MarkerHistory{Complete: true}, objects: make(map[string]MarkerObject), protected: true}
}
func (s *markerStore) Protected(context.Context) (bool, error) {
	if s.fault == "protection" {
		return true, io.ErrUnexpectedEOF
	}
	return s.protected, nil
}
func (s *markerStore) append(key string, deleted bool) string {
	id := fmt.Sprintf("version-%d", len(s.history.Versions)+1)
	v := MarkerVersion{Key: key, ID: id, Delete: deleted, Modified: time.Now().UTC().Truncate(time.Second).Add(time.Duration(len(s.history.Versions)) * time.Second)}
	s.history.Versions = append([]MarkerVersion{v}, s.history.Versions...)
	return id
}
func (s *markerStore) PutMarkerIfAbsent(_ context.Context, key string, body []byte, until time.Time) error {
	s.puts++
	if s.fault == "drop" || s.fault == "retry" && s.puts < 3 {
		return io.ErrUnexpectedEOF
	}
	if len(s.history.Versions) > 0 && !s.history.Versions[0].Delete {
		return fmt.Errorf("precondition failed")
	}
	id := s.append(key, false)
	s.objects[id] = MarkerObject{VersionID: id, Modified: s.history.Versions[0].Modified, Mode: "COMPLIANCE", RetainUntil: until, Body: bytes.Clone(body)}
	if s.fault == "lost acknowledgement" {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func (s *markerStore) MarkerVersions(context.Context, string) (MarkerHistory, error) {
	if s.fault == "list" {
		return s.history, io.ErrUnexpectedEOF
	}
	return s.history, nil
}
func (s *markerStore) ReadMarker(_ context.Context, key, id string) (MarkerObject, error) {
	if s.fault == "lock changed" {
		s.protected = false
	}
	if s.fault == "read" {
		return s.objects[id], io.ErrUnexpectedEOF
	}
	return s.objects[id], nil
}

func TestOldestConsumptionMarker(t *testing.T) {
	s := newMarkerStore()
	exerciseMarkerHistory(t, s, func(key string) error { s.append(key, true); return nil })
}

func TestMarkerResolution(t *testing.T) {
	p, m, until := markerFixture()
	for _, tc := range []struct {
		fault string
		puts  int
		want  error
	}{
		{"protection", 0, ErrMarkerUnavailable}, {"unprotected", 0, ErrBucketUnprotected},
		{"list", 1, ErrMarkerUnavailable}, {"read", 1, ErrMarkerUnavailable},
		{"lock changed", 1, ErrBucketUnprotected}, {"drop", 3, ErrMarkerUnavailable}, {"retry", 3, nil}, {"lost acknowledgement", 1, nil},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			s := newMarkerStore()
			s.fault = tc.fault
			s.protected = tc.fault != "unprotected"
			r, err := CheckMarker(t.Context(), s, p, m, until)
			if err != tc.want || s.puts != tc.puts || (r == (MarkerReceipt{})) != (err != nil) {
				t.Fatal(r, err, s.puts)
			}
		})
	}
}

func TestMarkerRejectsIncompleteEvidence(t *testing.T) {
	p, m, until := markerFixture()
	ctx := t.Context()
	for _, fault := range []string{"truncated", "wrong key", "null", "empty", "duplicate", "missing time", "reversed", "id mismatch", "missing read time", "read time differs", "governance", "short", "missing lock", "oversize", "trailing", "unknown", "duplicate JSON", "wrong checkpoint", "wrong pin", "node", "attempt"} {
		t.Run(fault, func(t *testing.T) {
			s := newMarkerStore()
			r, err := CheckMarker(ctx, s, p, m, until)
			if err != nil {
				t.Fatal(err)
			}
			v := &s.history.Versions[0]
			obj := s.objects[r.VersionID]
			want := ErrMarkerUnavailable
			switch fault {
			case "truncated":
				s.history.Complete = false
			case "wrong key":
				v.Key += "x"
			case "null":
				v.ID = "null"
			case "empty":
				v.ID = ""
			case "duplicate":
				s.history.Versions = append(s.history.Versions, *v)
			case "missing time":
				v.Modified = time.Time{}
			case "reversed":
				s.append(v.Key, false)
				s.history.Versions[0].Modified = v.Modified.Add(-time.Second)
			case "id mismatch":
				obj.VersionID = "other"
			case "missing read time":
				obj.Modified = time.Time{}
			case "read time differs":
				obj.Modified = obj.Modified.Add(time.Second)
			case "governance":
				obj.Mode = "GOVERNANCE"
				want = ErrBucketUnprotected
			case "short":
				obj.RetainUntil = until.Add(-time.Second)
				want = ErrBucketUnprotected
			case "missing lock":
				obj.RetainUntil = time.Time{}
				want = ErrBucketUnprotected
			case "oversize":
				obj.Body = bytes.Repeat([]byte("x"), MaxMarkerBytes+1)
			case "trailing":
				obj.Body = append(obj.Body, ' ')
			case "unknown":
				obj.Body = append([]byte(`{"extra":1,`), obj.Body[1:]...)
			case "duplicate JSON":
				obj.Body = append([]byte(`{"consumer":{},`), obj.Body[1:]...)
			case "wrong checkpoint":
				obj.Body = bytes.Replace(obj.Body, []byte(m.CheckpointID), []byte(p), 1)
			case "wrong pin":
				obj.Body = bytes.Replace(obj.Body, []byte(m.DurableManifestSHA256), []byte(sumBytes([]byte("other"))), 1)
			case "node":
				obj.Body = bytes.Replace(obj.Body, []byte(m.Consumer.NodeID), []byte(p), 1)
				want = ErrConsumedRemote
			case "attempt":
				obj.Body = bytes.Replace(obj.Body, []byte("local_resume"), []byte("cross_host"), 1)
			}
			s.objects[r.VersionID] = obj
			got, err := CheckMarker(ctx, s, p, m, until)
			if got != (MarkerReceipt{}) || err != want {
				t.Fatal(got, err)
			}
		})
	}
}

func TestMarkerInputAndHorizon(t *testing.T) {
	p, m, until := markerFixture()
	ctx := t.Context()
	s := newMarkerStore()
	refuse := func(ctx context.Context, project string, request ConsumptionMarker, deadline time.Time, want error) {
		t.Helper()
		if got, err := CheckMarker(ctx, s, project, request, deadline); err != want || got != (MarkerReceipt{}) || s.puts != 0 {
			t.Fatal("invalid request must never write", got, err, s.puts)
		}
	}
	for _, bad := range []time.Time{{}, time.Now().UTC().Truncate(time.Second), until.Add(time.Millisecond), until.In(time.FixedZone("other", 3600))} {
		refuse(ctx, p, m, bad, ErrBucketUnprotected)
	}
	for _, change := range []func(*ConsumptionMarker){
		func(v *ConsumptionMarker) { v.CheckpointID = "../other" },
		func(v *ConsumptionMarker) { v.DurableManifestSHA256 = "" },
		func(v *ConsumptionMarker) { v.Consumer.Kind = "other" },
		func(v *ConsumptionMarker) { v.Consumer.Kind = "cross_host" },
		func(v *ConsumptionMarker) { v.Consumer.TransferAttemptID = p },
		func(v *ConsumptionMarker) { v.Consumer.NodeID = "" },
		func(v *ConsumptionMarker) { v.Consumer.NodeID = "node-1" },
		func(v *ConsumptionMarker) { v.Consumer.MachineID = "" },
		func(v *ConsumptionMarker) { v.Time = time.Time{} },
	} {
		bad := m
		change(&bad)
		refuse(ctx, p, bad, until, ErrInvalid)
	}
	refuse(ctx, p+"/..", m, until, ErrInvalid)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, p, m, until, context.Canceled)
	if _, _, err := ObjectLimit(markerKey(p, m.CheckpointID)); err == nil {
		t.Fatal("artifact admission included the marker")
	}
}

func TestCrossHostMarkerBindsAttempt(t *testing.T) {
	p, m, until := markerFixture()
	s := newMarkerStore()
	m.Consumer.Kind = "cross_host"
	m.Consumer.TransferAttemptID = strings.Repeat("3", 32)
	if _, err := CheckMarker(t.Context(), s, p, m, until); err != nil {
		t.Fatal(err)
	}
	m.Consumer.TransferAttemptID = strings.Repeat("4", 32)
	if r, err := CheckMarker(t.Context(), s, p, m, until); err != ErrConsumedRemote || r != (MarkerReceipt{}) {
		t.Fatal(r, err)
	}
}

// A newer protected marker must never be treated as the original after a
// lifecycle deletion removes the older data version. ListObjectVersions
// returns deletes separately, so a tie cannot prove which came first.
func TestMarkerMissingOriginal(t *testing.T) {
	for _, fault := range []string{"earlier delete", "tied delete", "delete only", "original unreadable", "expired original"} {
		t.Run(fault, func(t *testing.T) {
			p, m, until := markerFixture()
			key := markerKey(p, m.CheckpointID)
			s := newMarkerStore()
			ctx := t.Context()
			first, err := CheckMarker(ctx, s, p, m, until)
			if err != nil {
				t.Fatal(err)
			}
			s.append(key, true)
			other := m
			other.Consumer.NodeID = strings.Repeat("a", 32)
			raw, _ := other.canonical()
			if err := s.PutMarkerIfAbsent(ctx, key, raw, until); err != nil {
				t.Fatal(err)
			}
			want := ErrMarkerUnavailable
			switch fault {
			case "earlier delete", "tied delete":
				delete(s.objects, first.VersionID)
				s.history.Versions = s.history.Versions[:2]
				if fault == "tied delete" {
					s.history.Versions[1].Modified = s.history.Versions[0].Modified
				}
			case "delete only":
				s.history.Versions = s.history.Versions[1:2]
				s.fault = "drop"
			case "original unreadable":
				delete(s.objects, first.VersionID)
			case "expired original":
				obj := s.objects[first.VersionID]
				obj.RetainUntil = time.Now().UTC().Add(-time.Hour)
				s.objects[first.VersionID] = obj
				want = ErrBucketUnprotected
			}
			s.puts = 0
			if got, err := CheckMarker(ctx, s, p, other, until); err != want || got != (MarkerReceipt{}) || s.puts != 1 {
				t.Fatalf("replacement after %s: receipt=%v error=%v puts=%d", fault, got, err, s.puts)
			}
		})
	}
}

func TestMarkerDataOrderPreservesProviderTies(t *testing.T) {
	p, m, _ := markerFixture()
	key := markerKey(p, m.CheckpointID)
	s := newMarkerStore()
	id := s.append(key, false)
	s.append(key, false)
	s.history.Versions[0].Modified = s.history.Versions[1].Modified
	if got, err := oldestData(key, s.history); err != nil || got.ID != id {
		t.Fatal("data order changed", got, err)
	}
}

// Return a complete body even after the caller's deadline to exercise the
// guard on the result, independent of how a particular SDK handles timeouts.
type slowMarkerRead struct {
	*markerStore
	delay time.Duration
}

func (s slowMarkerRead) ReadMarker(ctx context.Context, key, id string) (MarkerObject, error) {
	obj, err := s.markerStore.ReadMarker(ctx, key, id)
	time.Sleep(s.delay)
	return obj, err
}

func TestMarkerExpiredDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, m, until := markerFixture()
		s := newMarkerStore()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if got, err := CheckMarker(ctx, slowMarkerRead{s, 2 * time.Second}, p, m, until); err != context.DeadlineExceeded || got != (MarkerReceipt{}) {
			t.Fatal("late body accepted after timeout", got, err)
		}
		// The timed-out PUT actually succeeded. A retry resolves it by ID.
		if got, err := CheckMarker(t.Context(), s, p, m, until); err != nil || got.VersionID != "version-1" {
			t.Fatal("retry lost the original", got, err)
		}
		if got, err := CheckMarker(t.Context(), slowMarkerRead{s, time.Until(until)}, p, m, until); err != ErrBucketUnprotected || got != (MarkerReceipt{}) {
			t.Fatal("accepted after retention ended", got, err)
		}
	})
}

func TestMarkerImpossibleRetention(t *testing.T) {
	p, m, until := markerFixture()
	s := newMarkerStore()
	first, err := CheckMarker(t.Context(), s, p, m, until)
	if err != nil {
		t.Fatal(err)
	}
	// The version listing cannot place an explicitly locked PUT at or
	// after its own retain-until date, even if the body and ID match.
	s.history.Versions[0].Modified = until
	obj := s.objects[first.VersionID]
	obj.Modified = until
	s.objects[first.VersionID] = obj
	if r, err := CheckMarker(t.Context(), s, p, m, until); err != ErrBucketUnprotected || r != (MarkerReceipt{}) {
		t.Fatalf("confirmed impossible history: got %v, original %v", r, first)
	}
}

func TestMarkerOlderCrossHostAttempt(t *testing.T) {
	p, m, until := markerFixture()
	m.Consumer.Kind = "cross_host"
	m.Consumer.TransferAttemptID = strings.Repeat("3", 32)
	s := newMarkerStore()
	ctx := t.Context()
	first, err := CheckMarker(ctx, s, p, m, until)
	if err != nil {
		t.Fatal(err)
	}
	// The version listing has finer precision than the GET timestamp.
	s.history.Versions[0].Modified = s.history.Versions[0].Modified.Add(500 * time.Millisecond)
	s.append(markerKey(p, m.CheckpointID), true)
	other := m
	other.Consumer.TransferAttemptID = strings.Repeat("4", 32)
	if r, err := CheckMarker(ctx, s, p, other, until); err != ErrConsumedRemote || r != (MarkerReceipt{}) {
		t.Fatal("wrong transfer attempt accepted", r, err)
	}
	if r, err := CheckMarker(ctx, s, p, m, until); err != nil || r != first {
		t.Fatal("lost original protected version", r, err)
	}
	// A fully protected replacement cannot compensate for a weak original.
	obj := s.objects[first.VersionID]
	obj.Mode = "GOVERNANCE"
	s.objects[first.VersionID] = obj
	for _, request := range []ConsumptionMarker{m, other} {
		if r, err := CheckMarker(ctx, s, p, request, until); err != ErrBucketUnprotected || r != (MarkerReceipt{}) {
			t.Fatal("weak oldest version", r, err)
		}
	}
}
