package machines

import (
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
	for _, loc := range []*time.Location{time.Local, time.UTC, time.FixedZone("east", 2*60*60)} {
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
	}
}
