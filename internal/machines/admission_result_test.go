package machines

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// A first admission response must be the exact value every idempotent replay
// decodes from the stored admission result. Database scans return time.Local
// while JSON decoding returns UTC or a fixed offset, so returning the scanned
// row made the first response differ from its replays.
func TestAdmissionResultMatchesReplay(t *testing.T) {
	zones := []*time.Location{time.Local, time.UTC, time.FixedZone("east", 2*60*60), time.FixedZone("west", -(3*60*60 + 30*60))}
	for _, name := range []string{"America/New_York", "Europe/Bucharest", "Asia/Kolkata"} {
		if loc, err := time.LoadLocation(name); err == nil {
			zones = append(zones, loc)
		}
	}
	for _, loc := range zones {
		at := time.Date(2026, time.November, 17, 19, 24, 10, 842380000, loc)
		observed := at.Add(time.Second)
		scanned := Machine{ID: "machine", OperationID: "operation", CreatedAt: at, ObservedAt: &observed, Generation: 1, AssignmentEpoch: 1, DesiredState: "running", ObservedState: "pending"}
		first, stored, err := admissionResult(scanned)
		if err != nil {
			t.Fatal(err)
		}
		var replay Machine
		if err = json.Unmarshal([]byte(stored), &replay); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(first, replay) {
			t.Fatalf("%v: first response %#v differs from replay %#v", loc, first, replay)
		}
		if !first.CreatedAt.Equal(at) || !first.ObservedAt.Equal(observed) {
			t.Fatalf("%v: admission result changed the instant", loc)
		}
		// The API serializes the returned Machine with encoding/json, so the
		// first response body must be byte-identical to what the scanned row
		// produced before and to every replay.
		before, _ := json.Marshal(scanned)
		after, _ := json.Marshal(first)
		again, _ := json.Marshal(replay)
		if !bytes.Equal(before, after) || after == nil || !bytes.Equal(after, []byte(stored)) || !bytes.Equal(again, after) {
			t.Fatalf("%v: response JSON changed:\n%s\n%s\n%s", loc, before, after, again)
		}
	}
}
