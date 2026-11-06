package operations

import (
	"bytes"
	"context"
	"math"
	"testing"
)

// A nil DB is intentional: invalid requests must be rejected before opening a
// transaction, especially overflow revisions and unbounded observed payloads.
func TestTransitionRejectsInvalidInputBeforeDatabase(t *testing.T) {
	valid := TransitionRequest{ProjectID: "project", OperationID: "operation", Key: "transition", Status: "running"}
	tests := []struct {
		name   string
		change func(*TransitionRequest)
	}{
		{"malformed_json", func(r *TransitionRequest) { r.ObservedState = []byte(`{"broken":`) }},
		{"empty_present_json", func(r *TransitionRequest) { r.ObservedState = []byte{} }},
		{"oversized_json", func(r *TransitionRequest) {
			r.ObservedState = append(append([]byte{'"'}, bytes.Repeat([]byte{'x'}, 65536)...), '"')
		}},
		{"negative_revision", func(r *TransitionRequest) { r.ExpectedRevision = -1 }},
		{"revision_overflow", func(r *TransitionRequest) { r.ExpectedRevision = math.MaxInt64 }},
		{"missing_scope", func(r *TransitionRequest) { r.ProjectID = "" }},
		{"nul_key", func(r *TransitionRequest) { r.Key = "key\x00suffix" }},
		{"unsupported_status", func(r *TransitionRequest) { r.Status = "arbitrary" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := valid
			test.change(&r)
			if _, _, err := (Store{}).Transition(context.Background(), r); err == nil {
				t.Fatal("invalid transition accepted")
			}
		})
	}
}
