package httpapi

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// TestCheckpointColdRefusalReasonInBody (CKP-102): a cold recovery refused
// because the node left the checkpoint's host boot keeps the conflict class
// and names the typed reason, also when wrapped.
func TestCheckpointColdRefusalReasonInBody(t *testing.T) {
	for _, c := range []struct {
		err  error
		body string
	}{
		{&machines.CheckpointColdRefusal{Reason: machines.CheckpointColdOldBoot}, `{"error":"conflict","reason":"checkpoint_cold_old_boot"}`},
		{fmt.Errorf("admission: %w", &machines.CheckpointColdRefusal{Reason: machines.CheckpointColdOldBoot}), `{"error":"conflict","reason":"checkpoint_cold_old_boot"}`},
		{machines.ErrConflict, `{"error":"conflict"}`},
		{machines.ErrNoCapacity, `{"error":"no_capacity"}`},
	} {
		w := httptest.NewRecorder()
		machineError(w, c.err)
		if w.Code != 409 || w.Body.String() != c.body+"\n" {
			t.Fatalf("got %d %q, want 409 %s", w.Code, w.Body.String(), c.body)
		}
	}
}
