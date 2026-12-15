package inventorycodec

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestStrictRequestJSON(t *testing.T) {
	for name, read := range map[string]func([]byte) (hostruntime.RecoveryInventoryRequest, error){
		"teardown": DecodeRequest, "diagnostic": DecodeDiagnosticRequest,
	} {
		t.Run(name, func(t *testing.T) {
			for _, raw := range []string{
				"", "null", "[]", "{} {}", "{}x", `{"NodeID":"a","NodeID":"b"}`, `{"NodeID":"a","nodeid":"b"}`, `{"nodeid":"a"}`,
				`{"NodeID":"a","Node\u0049D":"b"}`, `{"Version":2,"Verſion":3}`, `{"unknown":1}`, `{"registrationGeneration":{}}`,
				`{"Owners":[{"project_id":"a","project_id":"b"}]}`, `{"Owners":[{"project_id":"a","Project_ID":"b"}]}`,
				`{"FleetProfile":{"Workspace":"a"}}`, `{"FleetProfile":{"initrd":{"unknown":1}}}`,
				`{"NodeID":"` + "\xff" + `"}`, `{"NodeID":"a","Version":"2"}`,
			} {
				if q, err := read([]byte(raw)); err == nil || !reflect.DeepEqual(q, hostruntime.RecoveryInventoryRequest{}) {
					t.Fatalf("accepted or returned partial request for %q", raw)
				}
			}
			// Keep the new version fields for the reader's typed refusal.
			q := hostruntime.RecoveryInventoryRequest{
				Version: 3, NodeID: "node", Owners: []hostruntime.RecoveryOwnerClaim{{ProjectID: "a"}, {ProjectID: "b"}},
				OldGenerations:         []hostruntime.HostGeneration{{BootID: "boot", ResourceEnvelope: &hostruntime.ResourceEnvelope{Version: 1}}},
				UndeliveredTransitions: []hostruntime.RecoveryUndeliveredTransition{{OperationID: "operation"}},
			}
			raw, err := json.MarshalIndent(q, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(raw)
			got, err := read(raw)
			if err != nil || !reflect.DeepEqual(got, q) || !bytes.Equal(raw, before) {
				t.Fatal("request did not round-trip unchanged", err)
			}
		})
	}
}

func TestDepth(t *testing.T) {
	type nested struct{ Next *nested }
	chain := func(n int) []byte { return []byte(strings.Repeat(`{"Next":`, n) + "{}" + strings.Repeat("}", n)) }
	if _, err := decode[nested](chain(64), MaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := decode[nested](chain(65), MaxRequestBytes); err == nil {
		t.Fatal("depth above 64 accepted")
	}
}

func TestObservation(t *testing.T) {
	if _, err := DecodeObservation([]byte(`{"generation":{"boot_id":"a","BOOT_ID":"b"}}`)); err == nil {
		t.Fatal("duplicate observation field accepted")
	}
	if obs, err := DecodeObservation([]byte(`{"generation":{"boot_id":"a"}}`)); err != nil || obs.Generation.BootID != "a" {
		t.Fatal("valid observation rejected", err)
	}
}

func TestInputLimits(t *testing.T) {
	raw := bytes.Repeat([]byte(" "), (8<<20)+1)
	copy(raw, "{}")
	for _, n := range []int{4 << 20, (4 << 20) + 1, 8 << 20, (8 << 20) + 1} {
		if _, err := DecodeRequest(raw[:n]); (err == nil) != (n <= 4<<20) {
			t.Fatalf("teardown length %d: %v", n, err)
		}
		if _, err := DecodeDiagnosticRequest(raw[:n]); (err == nil) != (n <= 8<<20) {
			t.Fatalf("diagnostic length %d: %v", n, err)
		}
		if _, err := DecodeObservation(raw[:n]); (err == nil) != (n <= 8<<20) {
			t.Fatalf("observation length %d: %v", n, err)
		}
	}
}

func TestTeardownProfile(t *testing.T) {
	const limit = 16 << 10
	for name, raw := range map[string]string{
		"duplicate":        `{"workspace":"/other","workspace":"/fixture"}`,
		"alias":            `{"Workspace":"/other","workspace":"/fixture"}`,
		"escaped":          `{"workspace":"/other","work\u0073pace":"/fixture"}`,
		"nested":           `{"initrd":{"path":"a"},"initrd":{"sha256":"b"}}`,
		"nested duplicate": `{"initrd":{"path":"a","path":"b"}}`,
		"invalid UTF-8":    `{"workspace":"` + "\xff" + `"}`,
		"null":             "null",
		"oversize":         "{}" + strings.Repeat(" ", limit-1),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeTeardownProfile([]byte(raw), limit); err == nil || !reflect.DeepEqual(got, hostruntime.Profile{}) {
				t.Fatal("accepted or returned a partial teardown profile")
			}
		})
	}
	want := hostruntime.Profile{Workspace: "/fixture", Initrd: &hostruntime.Artifact{Path: "a", SHA256: "b"}, PreviewPorts: []uint16{443}}
	raw, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, bytes.Repeat([]byte(" "), limit-len(raw))...)
	if got, err := DecodeTeardownProfile(raw, limit); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("valid pinned profile did not round-trip", err)
	}
}
