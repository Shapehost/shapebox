package httpapi

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

// TestCheckpointCleanupBindingIsConflict (CKP-112): a checkpoint cleanup
// completion that is not bound to exactly one row is a typed conflict. The
// node sees 409 conflict, as for every other refused completion, also when
// the error is wrapped.
func TestCheckpointCleanupBindingIsConflict(t *testing.T) {
	if !errors.Is(machines.ErrCheckpointCleanupBinding, machines.ErrConflict) {
		t.Fatal("ErrCheckpointCleanupBinding does not wrap ErrConflict")
	}
	for _, err := range []error{machines.ErrCheckpointCleanupBinding, fmt.Errorf("complete: %w", machines.ErrCheckpointCleanupBinding)} {
		w := httptest.NewRecorder()
		machineError(w, err)
		if w.Code != 409 || w.Body.String() != `{"error":"conflict"}`+"\n" {
			t.Fatalf("got %d %q, want 409 conflict", w.Code, w.Body.String())
		}
	}
}
