package httpapi

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/machines"
)

// TestHostStackRefusalReasonInBody (CKP-22): a RAM-checkpoint resume refused
// on an unsanctioned host stack keeps the conflict class and names the typed
// reason, also when wrapped.
func TestHostStackRefusalReasonInBody(t *testing.T) {
	for _, c := range []struct {
		err  error
		body string
	}{
		{&machines.HostStackRefusal{Reason: hoststack.ReasonChanged}, `{"error":"conflict","reason":"host_stack_changed"}`},
		{fmt.Errorf("admission: %w", &machines.HostStackRefusal{Reason: hoststack.ReasonUnverified}), `{"error":"conflict","reason":"host_stack_unverified"}`},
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
